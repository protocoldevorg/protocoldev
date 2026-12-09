/*
 * Kerberos v5 (RFC 4120) message decoder and Windows PAC (MS-PAC) inspector.
 *
 * ASN.1 decoding uses asn1js (MIT) for the generic BER tree; the Kerberos and
 * PAC interpretations below are implemented from the public specifications:
 *   - RFC 4120 (Kerberos V5) for the message structures.
 *   - MS-PAC (Privilege Attribute Certificate) for the PAC container.
 *   - MS-DTYP / DCE/RPC NDR rules for KERB_VALIDATION_INFO inside a PAC.
 */
import { fromBER } from "asn1js";
import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const TAG_CLASS_UNIVERSAL = 1;
const TAG_CLASS_APPLICATION = 2;
const TAG_CLASS_CONTEXT = 3;

const MAX_INPUT = 8 * 1024 * 1024;
const MAX_PAC_BUFFERS = 128;
const MAX_NDR_COUNT = 1 << 16;

export type KerberosInputMode = "auto" | "message" | "pac";

interface BlockLike {
  idBlock: { tagClass: number; tagNumber: number; isConstructed: boolean };
  lenBlock: { length: number };
  valueBlock: {
    value?: unknown;
    valueHex?: unknown;
    valueDec?: number;
    unusedBits?: number;
  };
}

const APPLICATION_TAGS: Record<number, string> = {
  1: "Ticket",
  2: "Authenticator",
  3: "EncTicketPart",
  4: "EncKDCRepPart",
  5: "EncAPRepPart",
  6: "EncKrbPrivPart",
  7: "EncKrbCredPart",
  10: "AS-REQ",
  11: "AS-REP",
  12: "TGS-REQ",
  13: "TGS-REP",
  14: "AP-REQ",
  15: "AP-REP",
  16: "KRB-SAFE",
  17: "KRB-PRIV",
  18: "KRB-CRED",
  30: "KRB-ERROR"
};

const ENCRYPTION_TYPES: Record<number, string> = {
  0: "NULL",
  1: "DES-CBC-CRC",
  2: "DES-CBC-MD5",
  3: "RC4-HMAC (RFC 4120)",
  4: "RC4-HMAC-EXP (RFC 4120)",
  5: "DES-CBC-CSHA1",
  6: "DES3-CBC-SHA1",
  7: "DES3-CBC-MD5",
  8: "RC4-HMAC-EXP",
  9: "RC4-HMAC-56",
  10: "DES3-CBC-SHA1K",
  11: "DES3-CBC-SHA1K2",
  12: "AES256-CTS-HMAC-SHA384-192",
  13: "AES256-CTS-HMAC-SHA384-192 (deprecated)",
  14: "AES128-CTS-HMAC-SHA256-128 (deprecated)",
  15: "AES256-CTS-HMAC-SHA384-192 (deprecated)",
  16: "DES3-CBC-SHA1",
  17: "AES128-CTS-HMAC-SHA1-96",
  18: "AES256-CTS-HMAC-SHA1-96",
  19: "AES128-CTS-HMAC-SHA256-128",
  20: "AES256-CTS-HMAC-SHA384-192",
  21: "RC4-HMAC-EXP",
  22: "RC4-HMAC",
  23: "RC4-HMAC",
  24: "RC4-HMAC-EXP",
  25: "CAMELLIA128-CTS-CMAC",
  26: "CAMELLIA256-CTS-CMAC",
  27: "SUBKEY-KEYMATERIAL",
  65: "AES128-CTS-HMAC-SHA1-96-SK",
  66: "AES256-CTS-HMAC-SHA1-96-SK",
  67: "AES128-CTS-HMAC-SHA256-128-SK",
  68: "AES256-CTS-HMAC-SHA384-192-SK",
  69: "CAMELLIA128-CTS-CMAC-SK",
  70: "CAMELLIA256-CTS-CMAC-SK"
};

/** DES, 3DES and RC4 based encryption types are considered weak today. */
const WEAK_ENCRYPTION_TYPES = new Set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 21, 22, 23, 24]);

const PRINCIPAL_TYPES: Record<number, string> = {
  0: "NT-UNKNOWN",
  1: "NT-PRINCIPAL",
  2: "NT-SRV-INST",
  3: "NT-SRV-HST",
  4: "NT-SRV-XHST",
  5: "NT-UID",
  6: "NT-X500-PRINCIPAL",
  7: "NT-SMARTCARD",
  8: "NT-ENTERPRISE",
  9: "NT-OTHER",
  10: "NT-MD5",
  11: "NT-X509",
  12: "NT-SMARTCARD-ELSEWHERE",
  13: "NT-SMARTCARD-STRONG",
  14: "NT-DEVICECODE",
  15: "NT-TRUSTED-UNKNOWN",
  16: "NT-UNKNOWN-STRONG",
  17: "NT-DOMAIN-UNKNOWN",
  18: "NT-DOMAIN-ALIAS",
  19: "NT-DOMAIN",
  20: "NT-DOMAIN-STRONG",
  21: "NT-DSA",
  22: "NT-DELEGATION",
  23: "NT-MERCHANT-ACCOUNT",
  64: "NT-SMARTCARD-STRONG-KEY"
};

const PAC_BUFFER_TYPES: Record<number, string> = {
  1: "LOGON_INFO",
  2: "CREDENTIALS_INFO",
  6: "SERVER_CHECKSUM",
  7: "PRIVSVR_CHECKSUM",
  10: "CLIENT_INFO",
  11: "DELEGATION_INFO",
  12: "UPN_DNS_INFO",
  13: "CLIENT_CLAIMS_INFO",
  14: "DEVICE_INFO",
  17: "ATTRIBUTES_INFO",
  18: "REQUESTOR_INFO",
  20: "DEVICE_CLAIMS_INFO"
};

const ERROR_CODES: Record<number, string> = {
  0: "KDC_ERR_NONE",
  1: "KDC_ERR_NAME_EXP",
  2: "KDC_ERR_SERVICE_EXP",
  3: "KDC_ERR_BAD_PVNO",
  4: "KDC_ERR_C_OLD_MAST_KVNO",
  5: "KDC_ERR_S_OLD_MAST_KVNO",
  6: "KDC_ERR_C_PRINCIPAL_UNKNOWN",
  7: "KDC_ERR_S_PRINCIPAL_UNKNOWN",
  8: "KDC_ERR_PRINCIPAL_NOT_UNIQUE",
  9: "KDC_ERR_NULL_KEY",
  10: "KDC_ERR_CANNOT_POSTDATE",
  11: "KDC_ERR_NEVER_VALID",
  12: "KDC_ERR_POLICY",
  13: "KDC_ERR_BADOPTION",
  14: "KDC_ERR_ETYPE_NOSUPP",
  15: "KDC_ERR_SUMTYPE_NOSUPP",
  16: "KDC_ERR_PADATA_TYPE_NOSUPP",
  17: "KDC_ERR_TRTYPE_NOSUPP",
  18: "KDC_ERR_CLIENT_REVOKED",
  19: "KDC_ERR_SERVICE_REVOKED",
  20: "KDC_ERR_TGT_REVOKED",
  21: "KDC_ERR_CLIENT_NOTYET",
  22: "KDC_ERR_SERVICE_NOTYET",
  23: "KDC_ERR_KEY_EXPIRED",
  24: "KDC_ERR_PREAUTH_FAILED",
  25: "KDC_ERR_PREAUTH_REQUIRED",
  26: "KDC_ERR_SERVER_NOMATCH",
  27: "KDC_ERR_MUST_USE_USER2USER",
  28: "KDC_ERR_PATH_NOT_ACCEPTED",
  29: "KDC_ERR_SVC_UNAVAILABLE",
  31: "KRB_AP_ERR_BAD_INTEGRITY",
  32: "KRB_AP_ERR_TKT_EXPIRED",
  33: "KRB_AP_ERR_TKT_NYV",
  34: "KRB_AP_ERR_REPEAT",
  35: "KRB_AP_ERR_NOT_US",
  36: "KRB_AP_ERR_BADMATCH",
  37: "KRB_AP_ERR_SKEW",
  38: "KRB_AP_ERR_BADADDR",
  39: "KRB_AP_ERR_BADVERSION",
  40: "KRB_AP_ERR_MSG_TYPE",
  41: "KRB_AP_ERR_MODIFIED",
  42: "KRB_AP_ERR_BADORDER",
  44: "KRB_AP_ERR_BADKEYVER",
  45: "KRB_AP_ERR_NOKEY",
  46: "KRB_AP_ERR_MUT_FAIL",
  47: "KRB_AP_ERR_BADDIRECTION",
  48: "KRB_AP_ERR_METHOD",
  49: "KRB_AP_ERR_BADSEQ",
  50: "KRB_AP_ERR_INAPP_CKSUM",
  51: "KRB_AP_PATH_NOT_ACCEPTED",
  52: "KRB_ERR_RESPONSE_TOO_BIG",
  60: "KRB_ERR_GENERIC",
  61: "KRB_ERR_FIELD_TOOLONG",
  62: "KDC_ERROR_CLIENT_NOT_TRUSTED",
  63: "KDC_ERROR_KDC_NOT_TRUSTED",
  64: "KDC_ERROR_INVALID_SIG",
  65: "KDC_ERR_KEY_TOO_WEAK",
  66: "KDC_ERR_CERTIFICATE_MISMATCH",
  67: "KRB_AP_ERR_NO_TGT",
  68: "KDC_ERR_WRONG_REALM",
  69: "KRB_AP_ERR_USER_TO_USER_REQUIRED",
  70: "KDC_ERR_CANT_VERIFY_CERTIFICATE",
  71: "KDC_ERR_INVALID_CERTIFICATE",
  72: "KDC_ERR_REVOKED_CERTIFICATE",
  73: "KDC_ERR_REVOCATION_STATUS_UNKNOWN",
  74: "KDC_ERR_REVOCATION_STATUS_UNAVAILABLE",
  75: "KDC_ERR_CLIENT_NAME_MISMATCH",
  76: "KDC_ERR_KDC_NAME_MISMATCH",
  77: "KDC_ERR_INCONSISTENT_KEY_PURPOSE",
  78: "KDC_ERR_DIGEST_IN_CERT_NOT_ACCEPTED",
  79: "KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED",
  80: "KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED",
  81: "KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED",
  90: "KDC_ERR_PREAUTH_EXPIRED",
  91: "KDC_ERR_MORE_PREAUTH_DATA_REQUIRED",
  92: "KDC_ERR_PREAUTH_BAD_AUTHENTICATION_SET",
  93: "KDC_ERR_UNKNOWN_CRITICAL_FAST_OPTIONS"
};

/**
 * Kerberos flag bit strings are numbered from the most significant bit
 * (RFC 4120 flag 1 is the second most significant bit), which maps to the
 * 32-bit masks used by MIT krb5, Impacket and Windows. Flag number `n`
 * therefore corresponds to mask `1 << (31 - n)`.
 */
const TICKET_FLAGS: Record<string, string> = {
  "1073741824": "forwardable",
  "536870912": "forwarded",
  "268435456": "proxiable",
  "134217728": "proxy",
  "67108864": "may-postdate",
  "33554432": "postdated",
  "16777216": "invalid",
  "8388608": "renewable",
  "4194304": "initial",
  "2097152": "pre-authent",
  "1048576": "hw-authent",
  "524288": "transited-policy-checked",
  "262144": "ok-as-delegate",
  "65536": "enc-pa-rep",
  "32768": "anonymous"
};

const KDC_OPTIONS: Record<string, string> = {
  "1073741824": "forwardable",
  "536870912": "forwarded",
  "268435456": "proxiable",
  "134217728": "proxy",
  "67108864": "allow-postdate",
  "33554432": "postdated",
  "8388608": "renewable",
  "1048576": "opt-hardware-auth",
  "131072": "constrained-delegation",
  "65536": "canonicalize",
  "32768": "request-anonymous",
  "32": "disable-transited-check",
  "16": "renewable-ok",
  "8": "enc-tkt-in-skey",
  "2": "renew",
  "1": "validate"
};

const AP_OPTIONS: Record<string, string> = {
  "1073741824": "use-session-key",
  "536870912": "mutual-required"
};

const PADATA_TYPES: Record<number, string> = {
  1: "PA-TGS-REQ",
  2: "PA-ENC-TIMESTAMP",
  3: "PA-PW-SALT",
  5: "PA-ENC-UNION",
  6: "PA-SASL-REQ",
  7: "PA-SASL-RESP",
  128: "PA-PAC-REQUEST",
  129: "PA-ENC-TS-ENC",
  130: "PA-PAC-OPTIONS",
  131: "PA_AS-REQ",
  132: "PA_AS-REP",
  133: "PA_TGS-REP",
  150: "PA-ETYPE-INFO",
  151: "PA-ETYPE-INFO2"
};

const USER_ACCOUNT_CONTROL: Record<number, string> = {
  0x0001: "SCRIPT",
  0x0002: "ACCOUNTDISABLE",
  0x0008: "HOMEDIR_REQUIRED",
  0x0010: "LOCKOUT",
  0x0020: "PASSWD_NOTREQD",
  0x0040: "PASSWD_CANT_CHANGE",
  0x0080: "ENABLED",
  0x0100: "TEMP_DUPLICATE_ACCOUNT",
  0x0200: "NORMAL_ACCOUNT",
  0x0400: "INTERDOMAIN_TRUST_ACCOUNT",
  0x0800: "WORKSTATION_TRUST_ACCOUNT",
  0x1000: "SERVER_TRUST_ACCOUNT",
  0x10000: "DONT_EXPIRE_PASSWD",
  0x20000: "MNS_LOGON_ACCOUNT",
  0x40000: "SMART_CARD_REQUIRED",
  0x80000: "TRUSTED_FOR_DELEGATION",
  0x100000: "NOT_DELEGATED",
  0x200000: "USE_DES_KEY_ONLY",
  0x400000: "DONT_REQUIRE_PREAUTH",
  0x800000: "PASSWORD_EXPIRED",
  0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
  0x2000000: "PARTIAL_SECRETS_ACCOUNT"
};

const CHECKSUM_TYPES: Record<number, string> = {
  0: "hmac-md5",
  1: "hmac-md5-96",
  2: "hmac-sha1-96-aes128",
  3: "hmac-sha1-96-aes256",
  4: "hmac-sha1-96",
  7: "hmac-md5-96-explicit",
  8: "hmac-sha1-96-explicit",
  9: "hmac-sha1-96-aes128-explicit",
  10: "hmac-sha1-96-aes256-explicit",
  0x8000: "KEY_CHECKSUM"
};

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-f]/gi, "");
  const bytes = new Uint8Array(Math.floor(clean.length / 2));
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(clean.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function children(block: BlockLike | undefined): BlockLike[] {
  const value = block?.valueBlock?.value;
  return Array.isArray(value) ? (value as BlockLike[]) : [];
}

/** Descend through explicit context/application wrappers to the tagged value. */
function primitive(block: BlockLike | undefined): BlockLike | undefined {
  let current = block;
  for (let depth = 0; depth < 4 && current; depth += 1) {
    const tagClass = current.idBlock.tagClass;
    if (tagClass !== TAG_CLASS_CONTEXT && tagClass !== TAG_CLASS_APPLICATION) break;
    const inner = children(current);
    if (inner.length !== 1) break;
    current = inner[0];
  }
  return current;
}

/** Children of the universal SEQUENCE carried by a (possibly tagged) block. */
function sequenceChildren(block: BlockLike | undefined): BlockLike[] {
  let current = block;
  for (let depth = 0; depth < 4 && current; depth += 1) {
    const tagClass = current.idBlock.tagClass;
    if (tagClass !== TAG_CLASS_CONTEXT && tagClass !== TAG_CLASS_APPLICATION) break;
    const inner = children(current);
    if (inner.length !== 1) break;
    current = inner[0];
  }
  return children(current);
}

function fieldByTag(fields: BlockLike[], tag: number): BlockLike | undefined {
  return fields.find((field) => field.idBlock.tagClass === TAG_CLASS_CONTEXT && field.idBlock.tagNumber === tag);
}

function readInteger(block: BlockLike | undefined): number | undefined {
  const value = primitive(block);
  if (!value) return undefined;
  const bytes = valueBytes(value);
  if (bytes && bytes.length > 0) {
    let result = 0n;
    for (const byte of bytes) result = (result << 8n) | BigInt(byte);
    if (bytes[0] & 0x80) result -= 1n << BigInt(bytes.length * 8);
    if (result >= BigInt(Number.MIN_SAFE_INTEGER) && result <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(result);
    return undefined;
  }
  const decoded = value.valueBlock?.valueDec;
  if (typeof decoded === "number" && Number.isFinite(decoded)) return decoded;
  return undefined;
}

function readText(block: BlockLike | undefined): string | undefined {
  const value = primitive(block);
  if (!value) return undefined;
  const raw = value.valueBlock?.value;
  if (typeof raw === "string" && raw.length > 0) return raw;
  if (raw instanceof Date) return raw.toISOString();
  const bytes = valueBytes(value);
  if (bytes) {
    try {
      return new TextDecoder().decode(bytes);
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * KerberosTime is a GeneralizedTime such as `20251201100000Z`. asn1js keeps the
 * raw characters in `valueHex`, so the value is parsed here instead of relying
 * on the library's Date conversion.
 */
function readTime(block: BlockLike | undefined): string | undefined {
  const value = primitive(block);
  if (!value) return undefined;
  const bytes = valueBytes(value);
  if (bytes && bytes.length > 0) {
    const text = new TextDecoder().decode(bytes).trim();
    const generalized = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/.exec(text);
    if (generalized) {
      const [, year, month, day, hour, minute, second, fraction = "", zone = "Z"] = generalized;
      const offset = zone === "Z" ? "Z" : zone.includes(":") ? zone : `${zone.slice(0, 3)}:${zone.slice(3)}`;
      return `${year}-${month}-${day}T${hour}:${minute}:${second}${fraction}${offset}`;
    }
    const utc = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (utc) {
      const [, year, month, day, hour, minute, second] = utc;
      const fullYear = Number(year) >= 50 ? `19${year}` : `20${year}`;
      return `${fullYear}-${month}-${day}T${hour}:${minute}:${second}Z`;
    }
  }
  const raw = value.valueBlock?.value;
  if (raw instanceof Date) return raw.toISOString();
  if (typeof raw === "string" && raw.length > 0) return raw;
  return undefined;
}

/** Raw octets of a primitive value (asn1js exposes them through valueHex). */
function valueBytes(block: BlockLike | undefined): Uint8Array | undefined {
  const value = primitive(block);
  if (!value) return undefined;
  const hex = value.valueBlock?.valueHex;
  if (typeof hex === "string") return hexToBytes(hex);
  if (hex instanceof ArrayBuffer) return new Uint8Array(hex.slice(0));
  if (ArrayBuffer.isView(hex)) {
    const view = hex as ArrayBufferView;
    return new Uint8Array(view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength));
  }
  return undefined;
}

function readOctets(block: BlockLike | undefined): Uint8Array | undefined {
  return valueBytes(block);
}

function readFlags(block: BlockLike | undefined): number | undefined {
  const bytes = valueBytes(block);
  if (!bytes) return undefined;
  if (bytes.length === 0) return 0;
  let result = 0;
  for (let index = 0; index < Math.min(4, bytes.length); index += 1) result = (result << 8) | bytes[index];
  return result >>> 0;
}

/** Windows bit masks (for example USER_ACCOUNT_CONTROL) count from the LSB. */
/** Decodes Windows/RFC bit masks (for example KDC options or account flags). */
function decodeMaskNames(value: number, table: Record<string, string>): string[] {
  return Object.entries(table)
    .filter(([mask]) => (value & Number(mask)) !== 0)
    .map(([, name]) => name);
}

function encryptionTypeName(etype: number): string {
  return ENCRYPTION_TYPES[etype] ?? `Unknown etype ${etype}`;
}

/** MS-PAC LOGON_INFO UserFlags use Windows LSB-based masks, not ticket flag numbers. */
const PAC_USER_FLAGS: Record<string, string> = {
  "1": "USER_RESOURCE_GROUPS",
  "2": "USER_EXTRA_SIDS"
};

interface PrincipalInfo {
  nameType: number;
  nameTypeName: string;
  components: string[];
  principal: string;
}

function decodePrincipal(block: BlockLike | undefined): PrincipalInfo | undefined {
  if (!block) return undefined;
  const fields = sequenceChildren(block);
  const nameType = readInteger(fieldByTag(fields, 0)) ?? 0;
  const stringsBlock = fieldByTag(fields, 1);
  const components = stringsBlock
    ? sequenceChildren(stringsBlock).map((item) => readText(item) ?? "").filter((item) => item.length > 0)
    : [];
  return {
    nameType,
    nameTypeName: PRINCIPAL_TYPES[nameType] ?? `Unknown name type ${nameType}`,
    components,
    principal: components.join("/")
  };
}

interface EncryptedDataInfo {
  etype: number;
  etypeName: string;
  kvno?: number;
  cipherLength: number;
}

function decodeEncryptedData(block: BlockLike | undefined): EncryptedDataInfo | undefined {
  if (!block) return undefined;
  const fields = sequenceChildren(block);
  const etype = readInteger(fieldByTag(fields, 0)) ?? -1;
  const kvno = readInteger(fieldByTag(fields, 1));
  const cipher = readOctets(fieldByTag(fields, 2));
  return {
    etype,
    etypeName: encryptionTypeName(etype),
    ...(typeof kvno === "number" ? { kvno } : {}),
    cipherLength: cipher?.byteLength ?? 0
  };
}

interface TicketInfo {
  tktVno?: number;
  realm?: string;
  sname?: PrincipalInfo;
  encPart?: EncryptedDataInfo;
}

function decodeTicket(block: BlockLike | undefined): TicketInfo | undefined {
  if (!block) return undefined;
  const fields = sequenceChildren(block);
  const realm = readText(fieldByTag(fields, 1));
  return {
    tktVno: readInteger(fieldByTag(fields, 0)),
    ...(realm ? { realm } : {}),
    sname: decodePrincipal(fieldByTag(fields, 2)),
    encPart: decodeEncryptedData(fieldByTag(fields, 3))
  };
}

interface HostAddressInfo {
  type: number;
  typeName: string;
  address: string;
}

const ADDRESS_TYPES: Record<number, string> = {
  1: "IPv6",
  2: "IPv4",
  3: "IPv4-raw",
  4: "IPv6-raw"
};

function decodeHostAddresses(block: BlockLike | undefined): HostAddressInfo[] {
  if (!block) return [];
  return sequenceChildren(block).map((entry) => {
    const fields = sequenceChildren(entry);
    const type = readInteger(fieldByTag(fields, 0)) ?? -1;
    const raw = readOctets(fieldByTag(fields, 1)) ?? new Uint8Array();
    let address = bytesToHex(raw);
    if (type === 2 && raw.byteLength === 4) address = Array.from(raw).join(".");
    if (type === 1 && raw.byteLength === 16) {
      const groups: string[] = [];
      for (let index = 0; index < 16; index += 2) {
        groups.push(((raw[index] << 8) | raw[index + 1]).toString(16));
      }
      address = groups.join(":");
    }
    return { type, typeName: ADDRESS_TYPES[type] ?? `Unknown address type ${type}`, address };
  });
}

interface KdcReqBodyInfo {
  kdcOptions?: { value: number; names: string[] };
  cname?: PrincipalInfo;
  realm?: string;
  sname?: PrincipalInfo;
  from?: string;
  till?: string;
  rtime?: string;
  nonce?: number;
  etypes: Array<{ etype: number; name: string }>;
  addresses: HostAddressInfo[];
  additionalTickets: TicketInfo[];
}

function decodeKdcReqBody(block: BlockLike | undefined): KdcReqBodyInfo | undefined {
  if (!block) return undefined;
  const fields = sequenceChildren(block);
  const options = readFlags(fieldByTag(fields, 0));
  const realm = readText(fieldByTag(fields, 2));
  const nonce = readInteger(fieldByTag(fields, 7));
  const etypes: Array<{ etype: number; name: string }> = [];
  const etypeBlock = fieldByTag(fields, 8);
  if (etypeBlock) {
    for (const item of sequenceChildren(etypeBlock)) {
      const etype = readInteger(item);
      if (typeof etype === "number") etypes.push({ etype, name: encryptionTypeName(etype) });
    }
  }
  const additionalTickets: TicketInfo[] = [];
  const ticketBlock = fieldByTag(fields, 11);
  if (ticketBlock) {
    for (const item of sequenceChildren(ticketBlock)) {
      const ticket = decodeTicket(item);
      if (ticket) additionalTickets.push(ticket);
    }
  }
  return {
    ...(typeof options === "number" ? { kdcOptions: { value: options, names: decodeMaskNames(options, KDC_OPTIONS) } } : {}),
    cname: decodePrincipal(fieldByTag(fields, 1)),
    ...(realm ? { realm } : {}),
    sname: decodePrincipal(fieldByTag(fields, 3)),
    from: readTime(fieldByTag(fields, 4)),
    till: readTime(fieldByTag(fields, 5)),
    rtime: readTime(fieldByTag(fields, 6)),
    ...(typeof nonce === "number" ? { nonce } : {}),
    etypes,
    addresses: decodeHostAddresses(fieldByTag(fields, 9)),
    additionalTickets
  };
}

interface PadataInfo {
  type: number;
  typeName: string;
  valueLength: number;
}

function decodePadata(block: BlockLike | undefined): PadataInfo[] {
  if (!block) return [];
  return sequenceChildren(block).map((entry) => {
    const fields = sequenceChildren(entry);
    const type = readInteger(fieldByTag(fields, 1)) ?? -1;
    const value = readOctets(fieldByTag(fields, 2));
    return {
      type,
      typeName: PADATA_TYPES[type] ?? `Unknown PA-DATA type ${type}`,
      valueLength: value?.byteLength ?? 0
    };
  });
}

interface KerberosMessage {
  messageType: string;
  applicationTag?: number;
  pvno?: number;
  msgType?: number;
  apOptions?: { value: number; names: string[] };
  ticket?: TicketInfo;
  authenticator?: EncryptedDataInfo;
  encPart?: EncryptedDataInfo;
  crealm?: string;
  cname?: PrincipalInfo;
  sname?: PrincipalInfo;
  padata: PadataInfo[];
  reqBody?: KdcReqBodyInfo;
  errorCode?: number;
  errorName?: string;
  ctime?: string;
  cusec?: number;
  stime?: string;
  susec?: number;
  eText?: string;
  eDataLength?: number;
}

function decodeKerberosMessage(root: BlockLike): KerberosMessage {
  const applicationTag =
    root.idBlock.tagClass === TAG_CLASS_APPLICATION ? root.idBlock.tagNumber : undefined;
  const fields = sequenceChildren(root);
  const msgType = readInteger(fieldByTag(fields, applicationTag === 10 || applicationTag === 12 ? 2 : 1));
  const messageType = APPLICATION_TAGS[applicationTag ?? -1] ?? `APPLICATION ${applicationTag ?? "?"}`;
  const pvno = readInteger(fieldByTag(fields, applicationTag === 10 || applicationTag === 12 ? 1 : 0));

  const message: KerberosMessage = {
    messageType,
    ...(typeof applicationTag === "number" ? { applicationTag } : {}),
    ...(typeof pvno === "number" ? { pvno } : {}),
    ...(typeof msgType === "number" ? { msgType } : {}),
    padata: []
  };

  if (applicationTag === 10 || applicationTag === 12) {
    message.padata = decodePadata(fieldByTag(fields, 3));
    message.reqBody = decodeKdcReqBody(fieldByTag(fields, 4));
    return message;
  }

  if (applicationTag === 11 || applicationTag === 13) {
    message.padata = decodePadata(fieldByTag(fields, 2));
    message.crealm = readText(fieldByTag(fields, 3));
    message.cname = decodePrincipal(fieldByTag(fields, 4));
    message.ticket = decodeTicket(fieldByTag(fields, 5));
    message.encPart = decodeEncryptedData(fieldByTag(fields, 6));
    return message;
  }

  if (applicationTag === 14) {
    const options = readFlags(fieldByTag(fields, 2));
    message.apOptions = typeof options === "number" ? { value: options, names: decodeMaskNames(options, AP_OPTIONS) } : undefined;
    message.ticket = decodeTicket(fieldByTag(fields, 3));
    message.authenticator = decodeEncryptedData(fieldByTag(fields, 4));
    return message;
  }

  if (applicationTag === 15) {
    message.encPart = decodeEncryptedData(fieldByTag(fields, 2));
    return message;
  }

  if (applicationTag === 30) {
    const errorCode = readInteger(fieldByTag(fields, 6));
    message.ctime = readTime(fieldByTag(fields, 2));
    message.cusec = readInteger(fieldByTag(fields, 3));
    message.stime = readTime(fieldByTag(fields, 4));
    message.susec = readInteger(fieldByTag(fields, 5));
    if (typeof errorCode === "number") {
      message.errorCode = errorCode;
      message.errorName = ERROR_CODES[errorCode] ?? `Unknown error code ${errorCode}`;
    }
    message.crealm = readText(fieldByTag(fields, 7));
    message.cname = decodePrincipal(fieldByTag(fields, 8));
    message.sname = decodePrincipal(fieldByTag(fields, 10));
    message.eText = readText(fieldByTag(fields, 11));
    const eData = readOctets(fieldByTag(fields, 12));
    message.eDataLength = eData?.byteLength ?? 0;
    return message;
  }

  if (applicationTag === 1) {
    message.ticket = decodeTicket(root);
    return message;
  }

  return message;
}

class Cursor {
  private offset: number;

  constructor(private readonly source: Uint8Array, offset = 0) {
    this.offset = offset;
  }

  get position(): number {
    return this.offset;
  }

  get remaining(): number {
    return this.source.byteLength - this.offset;
  }

  align(): void {
    const padding = (4 - (this.offset % 4)) % 4;
    this.offset += padding;
  }

  private require(length: number, label: string): void {
    if (length < 0 || this.offset + length > this.source.byteLength) {
      throw new InspectionError(`Truncated PAC data while reading ${label}.`);
    }
  }

  u8(label = "a byte"): number {
    this.require(1, label);
    return this.source[this.offset++];
  }

  u16(label = "a 16-bit value"): number {
    this.require(2, label);
    const value = this.source[this.offset] | (this.source[this.offset + 1] << 8);
    this.offset += 2;
    return value;
  }

  u32(label = "a 32-bit value"): number {
    this.require(4, label);
    const view = new DataView(this.source.buffer, this.source.byteOffset + this.offset, 4);
    this.offset += 4;
    return view.getUint32(0, true);
  }

  u64(label = "a 64-bit value"): number {
    this.require(8, label);
    const view = new DataView(this.source.buffer, this.source.byteOffset + this.offset, 8);
    this.offset += 8;
    const value = view.getBigUint64(0, true);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new InspectionError(`PAC offset ${label} is out of range.`);
    return Number(value);
  }

  bytes(length: number, label = "a byte string"): Uint8Array {
    this.require(length, label);
    const slice = this.source.slice(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }
}

function decodeUtf16(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  const usable = bytes.byteLength % 2 === 0 ? bytes : bytes.slice(0, bytes.byteLength - 1);
  return new TextDecoder("utf-16le").decode(usable).replace(/\0+$/, "");
}

interface SidInfo {
  sid: string;
  revision: number;
  authority: string;
  subAuthorities: number[];
}

function formatSid(revision: number, authority: number, subAuthorities: number[]): SidInfo {
  return {
    sid: `S-${revision}-${authority}-${subAuthorities.join("-")}`,
    revision,
    authority: String(authority),
    subAuthorities
  };
}

function readSidBlob(cursor: Cursor): SidInfo {
  const maximumCount = cursor.u32("SID sub-authority count");
  const revision = cursor.u8("SID revision");
  const count = cursor.u8("SID sub-authority count");
  const authorityBytes = cursor.bytes(6, "SID identifier authority");
  let authority = 0;
  for (const byte of authorityBytes) authority = authority * 256 + byte;
  const subAuthorities: number[] = [];
  for (let index = 0; index < count; index += 1) subAuthorities.push(cursor.u32("SID sub-authority"));
  cursor.align();
  if (maximumCount !== count) {
    // The conformant array prefix can disagree with the embedded count; the
    // embedded count is authoritative for the SID itself.
  }
  return formatSid(revision, authority, subAuthorities);
}

function readWstr(cursor: Cursor): string {
  cursor.u32("string maximum count");
  cursor.u32("string offset");
  const actualCount = cursor.u32("string actual count");
  if (actualCount > MAX_NDR_COUNT) throw new InspectionError("PAC string length is out of range.");
  const raw = cursor.bytes(actualCount * 2, "string data");
  cursor.align();
  return decodeUtf16(raw);
}

interface GroupSidInfo {
  rid: number;
  attributes: number;
  attributeNames: string[];
  sid?: string;
}

interface LogonInfo {
  midlHeader?: { version: number; endianness: number; headerLength: number; objectBufferLength: number };
  logonTime?: string;
  logoffTime?: string;
  kickOffTime?: string;
  passwordLastSet?: string;
  passwordCanChange?: string;
  passwordMustChange?: string;
  effectiveName?: string;
  fullName?: string;
  logonScript?: string;
  profilePath?: string;
  homeDirectory?: string;
  homeDirectoryDrive?: string;
  logonCount?: number;
  badPasswordCount?: number;
  userId?: number;
  primaryGroupId?: number;
  groupCount?: number;
  userFlags?: { value: number; names: string[] };
  logonServer?: string;
  logonDomainName?: string;
  domainSid?: string;
  userAccountControl?: { value: number; names: string[] };
  subAuthStatus?: number;
  lastSuccessfulLogon?: string;
  lastFailedLogon?: string;
  failedLogonCount?: number;
  sidCount?: number;
  groupSids: GroupSidInfo[];
  extraSids: Array<{ sid?: string; attributes: number }>;
  resourceGroupDomainSid?: string;
  resourceGroupCount?: number;
}

const SID_ATTRIBUTE_FLAGS: Record<number, string> = {
  0x00000001: "SE_GROUP_ATTRIBUTE_ENABLED",
  0x00000002: "SE_GROUP_ATTRIBUTE_ENABLED_BY_DEFAULT",
  0x00000004: "SE_GROUP_ATTRIBUTE_ENABLED_FOR_LOGON",
  0x00000008: "SE_GROUP_ATTRIBUTE_RESOURCE_GROUP",
  0x00000010: "SE_GROUP_ATTRIBUTE_ENABLED_FOR_LOCAL_LOGON",
  0x00000020: "SE_GROUP_ATTRIBUTE_ENABLED_FOR_GLOBAL_LOGON",
  0x00000040: "SE_GROUP_ATTRIBUTE_ENABLED_FOR_UNIVERSAL_LOGON"
};

function decodeSidAttributes(value: number): string[] {
  const names: string[] = [];
  for (const [mask, name] of Object.entries(SID_ATTRIBUTE_FLAGS)) {
    if ((value & Number(mask)) !== 0) names.push(name);
  }
  return names;
}


const LOGON_INFO_STRUCT_SIZE = 0xd8;

interface LogonInfoLayout {
  effectiveName: number;
  fullName: number;
  logonScript: number;
  profilePath: number;
  homeDirectory: number;
  homeDirectoryDrive: number;
  logonCount: number;
  badPasswordCount: number;
  userId: number;
  primaryGroupId: number;
  groupCount: number;
  userFlags: number;
  logonServer: number;
  logonDomainName: number;
  userAccountControl: number;
  subAuthStatus: number;
  sidCount: number;
}

const LOGON_INFO_LAYOUT: LogonInfoLayout = {
  effectiveName: 0x30,
  fullName: 0x38,
  logonScript: 0x40,
  profilePath: 0x48,
  homeDirectory: 0x50,
  homeDirectoryDrive: 0x58,
  logonCount: 0x60,
  badPasswordCount: 0x62,
  userId: 0x64,
  primaryGroupId: 0x68,
  groupCount: 0x6c,
  userFlags: 0x74,
  logonServer: 0x88,
  logonDomainName: 0x90,
  userAccountControl: 0xa4,
  subAuthStatus: 0xa8,
  sidCount: 0xc4
};

function readU16At(bytes: Uint8Array, offset: number): number | undefined {
  if (offset + 2 > bytes.byteLength) return undefined;
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32At(bytes: Uint8Array, offset: number): number | undefined {
  if (offset + 4 > bytes.byteLength) return undefined;
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 4);
  return view.getUint32(0, true);
}

function decodeLogonInfo(buffer: Uint8Array): LogonInfo {
  let blob = buffer;
  const info: LogonInfo = { groupSids: [], extraSids: [] };

  // MS-PAC buffers are wrapped in a MIDL "TypeSerialization1" header.
  const version = buffer.length >= 1 ? buffer[0] : -1;
  const endianness = buffer.length >= 2 ? buffer[1] : -1;
  const headerLength = readU16At(buffer, 2);
  if (version === 1 && (endianness === 0x10 || endianness === 0x00) && headerLength === 8 && buffer.byteLength >= 16) {
    const objectBufferLength = readU32At(buffer, 8) ?? 0;
    info.midlHeader = { version, endianness, headerLength, objectBufferLength };
    blob = buffer.slice(16, Math.min(buffer.byteLength, 16 + objectBufferLength));
  }

  if (blob.byteLength < LOGON_INFO_STRUCT_SIZE) {
    throw new InspectionError("PAC LOGON_INFO buffer is too short to contain a KERB_VALIDATION_INFO structure.");
  }

  // The NDR blob starts with a top-level referent identifier when it comes from
  // a MIDL-serialized buffer; raw KERB_VALIDATION_INFO blobs start directly.
  let structStart = 0;
  if (info.midlHeader && blob.byteLength >= LOGON_INFO_STRUCT_SIZE + 4) structStart = 4;

  const readFixed = (start: number): LogonInfo => {
    const view = new DataView(blob.buffer, blob.byteOffset + start, LOGON_INFO_STRUCT_SIZE);
    const result: LogonInfo = { groupSids: [], extraSids: [] };
    const times = [0x00, 0x08, 0x10, 0x18, 0x20, 0x28];
    const names = ["logonTime", "logoffTime", "kickOffTime", "passwordLastSet", "passwordCanChange", "passwordMustChange"] as const;
    times.forEach((offset, index) => {
      const low = view.getUint32(offset, true);
      const high = view.getUint32(offset + 4, true);
      const ticks = high * 4294967296 + low;
      if (ticks === 0) return;
      const date = new Date(ticks / 10000 - 11644473600000);
      if (!Number.isNaN(date.getTime())) (result as unknown as Record<string, unknown>)[names[index]] = date.toISOString();
    });
    result.logonCount = view.getUint16(LOGON_INFO_LAYOUT.logonCount, true);
    result.badPasswordCount = view.getUint16(LOGON_INFO_LAYOUT.badPasswordCount, true);
    result.userId = view.getUint32(LOGON_INFO_LAYOUT.userId, true);
    result.primaryGroupId = view.getUint32(LOGON_INFO_LAYOUT.primaryGroupId, true);
    result.groupCount = view.getUint32(LOGON_INFO_LAYOUT.groupCount, true);
    const userFlags = view.getUint32(LOGON_INFO_LAYOUT.userFlags, true);
    result.userFlags = { value: userFlags, names: decodeMaskNames(userFlags, PAC_USER_FLAGS) };
    const uac = view.getUint32(LOGON_INFO_LAYOUT.userAccountControl, true);
    result.userAccountControl = { value: uac, names: decodeMaskNames(uac, USER_ACCOUNT_CONTROL) };
    result.subAuthStatus = view.getUint32(LOGON_INFO_LAYOUT.subAuthStatus, true);
    result.sidCount = view.getUint32(LOGON_INFO_LAYOUT.sidCount, true);
    return result;
  };

  const parsed = readFixed(structStart);
  Object.assign(info, parsed);

  const cursor = new Cursor(blob, structStart + LOGON_INFO_STRUCT_SIZE);
  info.effectiveName = readWstr(cursor);
  info.fullName = readWstr(cursor);
  info.logonScript = readWstr(cursor);
  info.profilePath = readWstr(cursor);
  info.homeDirectory = readWstr(cursor);
  info.homeDirectoryDrive = readWstr(cursor);

  const groupMaximum = cursor.u32("group membership count");
  if (groupMaximum > MAX_NDR_COUNT) throw new InspectionError("PAC group membership count is out of range.");
  for (let index = 0; index < groupMaximum; index += 1) {
    const rid = cursor.u32("group relative id");
    const attributes = cursor.u32("group attributes");
    info.groupSids.push({ rid, attributes, attributeNames: decodeSidAttributes(attributes) });
  }
  cursor.align();

  info.logonServer = readWstr(cursor);
  info.logonDomainName = readWstr(cursor);

  const domainSid = readSidBlob(cursor);
  info.domainSid = domainSid.sid;

  const extraMaximum = cursor.u32("extra SID count");
  if (extraMaximum > MAX_NDR_COUNT) throw new InspectionError("PAC extra SID count is out of range.");
  const extraEntries: Array<{ attributes: number }> = [];
  for (let index = 0; index < extraMaximum; index += 1) {
    cursor.u32("extra SID referent");
    const attributes = cursor.u32("extra SID attributes");
    extraEntries.push({ attributes });
  }
  cursor.align();
  for (const entry of extraEntries) {
    const sid = readSidBlob(cursor);
    info.extraSids.push({ sid: sid.sid, attributes: entry.attributes });
  }

  const resourceDomainSid = readSidBlob(cursor);
  info.resourceGroupDomainSid = resourceDomainSid.sid;

  const resourceMaximum = cursor.u32("resource group count");
  if (resourceMaximum > MAX_NDR_COUNT) throw new InspectionError("PAC resource group count is out of range.");
  for (let index = 0; index < resourceMaximum; index += 1) {
    cursor.u32("resource group relative id");
    cursor.u32("resource group attributes");
  }
  cursor.align();
  info.resourceGroupCount = resourceMaximum;

  // Group memberships are relative ids inside the domain SID.
  const domainPrefix = info.domainSid;
  for (const group of info.groupSids) {
    if (domainPrefix) group.sid = `${domainPrefix}-${group.rid}`;
  }

  return info;
}

interface ClientInfo {
  clientId?: string;
  name?: string;
  upn?: string;
}

function decodeClientInfo(buffer: Uint8Array): ClientInfo {
  const cursor = new Cursor(buffer);
  const clientId = cursor.bytes(16, "client id");
  const nameLength = cursor.u16("client name length");
  const name = nameLength > 0 ? decodeUtf16(cursor.bytes(nameLength, "client name")) : undefined;
  const upnLength = readU16At(buffer, cursor.position);
  let upn: string | undefined;
  if (typeof upnLength === "number" && upnLength > 0 && cursor.position + 2 + upnLength <= buffer.byteLength) {
    cursor.u16("client UPN length");
    upn = decodeUtf16(cursor.bytes(upnLength, "client UPN"));
  }
  return {
    clientId: bytesToHex(clientId),
    ...(name ? { name } : {}),
    ...(upn ? { upn } : {})
  };
}

interface UpnDnsInfo {
  upn?: string;
  dnsDomainName?: string;
  flags: number;
}

function decodeUpnDnsInfo(buffer: Uint8Array): UpnDnsInfo {
  const upnLength = readU16At(buffer, 0) ?? 0;
  const upnOffset = readU16At(buffer, 2) ?? 0;
  const dnsLength = readU16At(buffer, 4) ?? 0;
  const dnsOffset = readU16At(buffer, 6) ?? 0;
  const flags = readU32At(buffer, 8) ?? 0;
  const readString = (length: number, offset: number): string | undefined => {
    if (!length || offset + length > buffer.byteLength) return undefined;
    return decodeUtf16(buffer.slice(offset, offset + length));
  };
  return {
    upn: readString(upnLength, upnOffset),
    dnsDomainName: readString(dnsLength, dnsOffset),
    flags
  };
}

interface SignatureInfo {
  signatureType?: number;
  signatureTypeName?: string;
  signatureLength: number;
}

function decodeSignatureData(buffer: Uint8Array): SignatureInfo {
  const signatureType = readU32At(buffer, 0);
  return {
    ...(typeof signatureType === "number" ? { signatureType } : {}),
    signatureTypeName:
      typeof signatureType === "number" ? CHECKSUM_TYPES[signatureType] ?? `Unknown checksum type ${signatureType}` : undefined,
    signatureLength: Math.max(0, buffer.byteLength - 4)
  };
}

interface PacBufferInfo {
  type: number;
  typeName: string;
  size: number;
  offset: number;
  decoded?: unknown;
}

interface PacInfo {
  cBuffers: number;
  version: number;
  buffers: PacBufferInfo[];
  logonInfo?: LogonInfo;
  clientInfo?: ClientInfo;
  upnDnsInfo?: UpnDnsInfo;
  serverChecksum?: SignatureInfo;
  privSvrChecksum?: SignatureInfo;
}

function looksLikePac(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 8) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, 8);
  const cBuffers = view.getUint32(0, true);
  const version = view.getUint32(4, true);
  if (cBuffers < 1 || cBuffers > MAX_PAC_BUFFERS) return false;
  if (version !== 0) return false;
  if (bytes.byteLength < 8 + cBuffers * 16) return false;
  return true;
}

function decodePac(buffer: Uint8Array): { pac: PacInfo; findings: Finding[] } {
  const findings: Finding[] = [];
  if (!looksLikePac(buffer)) {
    throw new InspectionError("Input does not look like a PAC container (cBuffers/version header is invalid).");
  }
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const cBuffers = view.getUint32(0, true);
  const version = view.getUint32(4, true);
  const pac: PacInfo = { cBuffers, version, buffers: [] };

  for (let index = 0; index < cBuffers; index += 1) {
    const base = 8 + index * 16;
    const type = view.getUint32(base, true);
    const size = view.getUint32(base + 4, true);
    const offset = Number(view.getBigUint64(base + 8, true));
    const typeName = PAC_BUFFER_TYPES[type] ?? `Unknown buffer type ${type}`;
    if (offset + size > buffer.byteLength) {
      findings.push(
        finding("error", "PAC buffer is out of bounds", `${typeName} claims ${size} bytes at offset ${offset}, beyond the ${buffer.byteLength}-byte PAC.`, `buffers[${index}]`)
      );
      continue;
    }
    const data = buffer.slice(offset, offset + size);
    const entry: PacBufferInfo = { type, typeName, size, offset };
    try {
      if (type === 1) {
        const logonInfo = decodeLogonInfo(data);
        pac.logonInfo = logonInfo;
        entry.decoded = logonInfo;
      } else if (type === 10) {
        const clientInfo = decodeClientInfo(data);
        pac.clientInfo = clientInfo;
        entry.decoded = clientInfo;
      } else if (type === 12) {
        const upnDnsInfo = decodeUpnDnsInfo(data);
        pac.upnDnsInfo = upnDnsInfo;
        entry.decoded = upnDnsInfo;
      } else if (type === 6) {
        const checksum = decodeSignatureData(data);
        pac.serverChecksum = checksum;
        entry.decoded = checksum;
      } else if (type === 7) {
        const checksum = decodeSignatureData(data);
        pac.privSvrChecksum = checksum;
        entry.decoded = checksum;
      } else if (type === 2) {
        const etype = readU32At(data, 4);
        entry.decoded = { version: readU32At(data, 0) ?? 0, etype: etype ?? 0, etypeName: encryptionTypeName(etype ?? 0), dataLength: Math.max(0, data.byteLength - 8) };
      }
    } catch (cause) {
      findings.push(
        finding("warning", `Could not decode ${typeName}`, cause instanceof Error ? cause.message : String(cause), `buffers[${index}]`)
      );
    }
    pac.buffers.push(entry);
  }

  if (!pac.buffers.some((entry) => entry.type === 6)) {
    findings.push(finding("warning", "PAC has no server checksum", "The SERVER_CHECKSUM buffer is missing, so the PAC signature cannot be validated."));
  }
  if (!pac.buffers.some((entry) => entry.type === 7)) {
    findings.push(finding("warning", "PAC has no KDC checksum", "The PRIVSVR_CHECKSUM buffer is missing, so the KDC signature cannot be validated."));
  }
  if (!pac.logonInfo) {
    findings.push(finding("info", "PAC has no LOGON_INFO buffer", "Group memberships and account details are carried by the LOGON_INFO buffer, which is absent here."));
  }

  return { pac, findings };
}

function collectWeakEncryptionFindings(etypes: number[], path: string): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<number>();
  for (const etype of etypes) {
    if (seen.has(etype)) continue;
    seen.add(etype);
    if (WEAK_ENCRYPTION_TYPES.has(etype)) {
      findings.push(
        finding(
          "warning",
          `Weak encryption type in use (${encryptionTypeName(etype)})`,
          `${encryptionTypeName(etype)} (etype ${etype}) is deprecated and vulnerable to offline attacks.`,
          path
        )
      );
    } else if (!ENCRYPTION_TYPES[etype]) {
      findings.push(finding("info", `Unknown encryption type ${etype}`, "This etype is not part of the RFC 4120 registry.", path));
    }
  }
  return findings;
}

function summarizeMessage(message: KerberosMessage): Record<string, unknown> {
  const summary: Record<string, unknown> = { messageType: message.messageType };
  if (typeof message.pvno === "number") summary.pvno = message.pvno;
  if (message.ticket?.realm) summary.realm = message.ticket.realm;
  if (message.ticket?.sname?.principal) summary.service = message.ticket.sname.principal;
  if (message.cname?.principal) summary.client = message.cname.principal;
  if (message.reqBody?.realm) summary.realm = message.reqBody.realm;
  if (message.reqBody?.sname?.principal) summary.service = message.reqBody.sname.principal;
  if (message.reqBody?.cname?.principal) summary.client = message.reqBody.cname.principal;
  if (message.encPart) summary.encryptionType = message.encPart.etypeName;
  if (message.authenticator) summary.authenticatorType = message.authenticator.etypeName;
  if (message.ticket?.encPart) summary.ticketType = message.ticket.encPart.etypeName;
  if (message.errorName) summary.error = message.errorName;
  if (message.errorCode !== undefined) summary.errorCode = message.errorCode;
  return summary;
}

export function inspectKerberos(input: string, mode: KerberosInputMode = "auto"): InspectionResult {
  const parsed = parseBinaryInput(input);
  const bytes = parsed.bytes;
  if (bytes.byteLength > MAX_INPUT) throw new InspectionError("Input is larger than the 8 MiB safety limit.");

  const findings: Finding[] = [];
  const usePac = mode === "pac" || (mode === "auto" && looksLikePac(bytes));

  if (usePac) {
    const { pac, findings: pacFindings } = decodePac(bytes);
    findings.push(...pacFindings);
    const groupSids = pac.logonInfo?.groupSids ?? [];
    const summary = {
      format: "PAC (MS-PAC)",
      cBuffers: pac.cBuffers,
      version: pac.version,
      bufferTypes: pac.buffers.map((entry) => entry.typeName),
      user: pac.logonInfo?.effectiveName ?? pac.clientInfo?.name,
      domain: pac.logonInfo?.logonDomainName,
      domainSid: pac.logonInfo?.domainSid,
      groupSidCount: groupSids.length,
      extraSidCount: pac.logonInfo?.extraSids.length ?? 0
    };
    if (groupSids.length > 0) {
      findings.push(
        finding("info", `${groupSids.length} group membership${groupSids.length === 1 ? "" : "s"} in PAC`, groupSids.map((group) => group.sid ?? `RID ${group.rid}`).join(", "))
      );
    }
    return { summary, findings, data: pac };
  }

  let tree: { offset: number; result: unknown };
  try {
    tree = fromBER(bytes, { parseEmbedded: true });
  } catch (cause) {
    throw new InspectionError(`Input is not valid ASN.1 BER: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
  const root = tree.result as BlockLike;
  if (root.idBlock.tagClass !== TAG_CLASS_APPLICATION) {
    throw new InspectionError(
      `Expected a Kerberos application-tagged message but found tag class ${root.idBlock.tagClass}. Paste a Kerberos ASN.1 message or a PAC blob.`
    );
  }
  if (tree.offset !== bytes.byteLength) {
    findings.push(
      finding("warning", "Trailing data after the Kerberos message", `${bytes.byteLength - tree.offset} trailing byte(s) were not part of the decoded structure.`)
    );
  }

  const message = decodeKerberosMessage(root);
  if (message.pvno !== undefined && message.pvno !== 5) {
    findings.push(finding("warning", `Unexpected protocol version ${message.pvno}`, "Kerberos V5 messages use pvno 5."));
  }

  const requestedEtypes = message.reqBody?.etypes.map((entry) => entry.etype) ?? [];
  if (message.reqBody) {
    findings.push(...collectWeakEncryptionFindings(requestedEtypes, "reqBody.etypes"));
    const options = message.reqBody.kdcOptions?.names ?? [];
    if (options.includes("renewable")) {
      findings.push(finding("info", "Renewable ticket requested", "The KDC options include the renewable flag."));
    }
    if (options.includes("forwardable")) {
      findings.push(finding("info", "Forwardable ticket requested", "The KDC options include the forwardable flag."));
    }
  }
  const messageEtypes = [message.ticket?.encPart?.etype, message.encPart?.etype, message.authenticator?.etype].filter(
    (etype): etype is number => typeof etype === "number"
  );
  findings.push(...collectWeakEncryptionFindings(messageEtypes, "encryptionTypes"));

  if (message.errorCode !== undefined) {
    const severity = message.errorCode === 0 ? "info" : "warning";
    findings.push(finding(severity, `Kerberos error ${message.errorCode}`, message.errorName ?? "Unknown error code."));
  }

  if (message.ticket?.encPart && message.ticket.encPart.cipherLength > 0) {
    findings.push(
      finding(
        "info",
        "Ticket contents are encrypted",
        `The ticket is protected with ${message.ticket.encPart.etypeName}; ticket flags and the Windows PAC are inside the encrypted part and require the service or KDC key to decode.`
      )
    );
  }

  const summary = summarizeMessage(message);
  return { summary, findings, data: message };
}
