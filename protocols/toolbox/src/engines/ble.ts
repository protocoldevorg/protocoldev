/**
 * Inspector for the Bluetooth Low Energy.
 *
 * The engine decodes the three layers a developer meets when a Bluetooth
 * capture reaches the desk:
 *
 * - The advertising data of a broadcaster, the structures of the supplement
 *   of the core specification, with the assigned numbers of the Bluetooth SIG.
 * - The packets of the host controller interface, the commands, the events,
 *   and the data of the ACL, either as a single packet or as a log of the
 *   format `btsnoop` that Android and the tools of the Bluetooth SIG write.
 * - The protocol of the attribute, the PDUs of a GATT trace, which rebuilds
 *   the services and the characteristics of a peripheral.
 *
 * Every packet is checked against the rules of the specification: the length
 * of a structure, the length of a packet, the MTU of a connection, and the
 * relation of the requests and the responses.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";
import {
  BLE_AD_TYPES,
  BLE_APPEARANCE_CATEGORIES,
  BLE_CHARACTERISTIC_UUIDS,
  BLE_COMPANY_IDS,
  BLE_DESCRIPTOR_UUIDS,
  BLE_SERVICE_UUIDS
} from "./ble-assigned";

const MAX_INPUT = 8 * 1024 * 1024;

/** The base UUID of the Bluetooth SIG. */
const BASE_UUID = "00000000-0000-1000-8000-00805f9b34fb";

export type BleMode = "advertising" | "hci" | "gatt";

export interface BleInput {
  mode: BleMode;
  /** The payload as hexadecimal, Base64, or the text of a `btsnoop` log. */
  payload: string;
}

/** A structure of the advertising data. */
export interface AdvertisingStructure {
  offset: number;
  length: number;
  type: number;
  typeName: string;
  data: string;
  detail?: Record<string, unknown>;
}

export interface AdvertisingPayload {
  structures: AdvertisingStructure[];
  flags?: string[];
  names: string[];
  services: Array<{ uuid: string; name?: string }>;
  manufacturerData: Array<{ companyId: number; company?: string; data: string }>;
  serviceData: Array<{ uuid: string; name?: string; data: string }>;
  txPower?: number;
  rssi?: number;
  complete: boolean;
}

/**
 * The flags of the advertising data.
 *
 * The names follow the reading that the stacks of the ecosystem use, which
 * the Nordic SDK, the kernel of Linux, and Android share: the bit 1 marks the
 * general discoverable mode and the bit 2 that the device does not support
 * BR/EDR. The captures of the field show the value 0x06 for a peripheral of
 * Bluetooth Low Energy only.
 */
const AD_FLAGS: Array<{ bit: number; name: string }> = [
  { bit: 0, name: "LE Limited Discoverable Mode" },
  { bit: 1, name: "LE General Discoverable Mode" },
  { bit: 2, name: "BR/EDR Not Supported" },
  { bit: 3, name: "Simultaneous LE and BR/EDR to the same device capable (controller)" },
  { bit: 4, name: "Simultaneous LE and BR/EDR to the same device capable (host)" },
  { bit: 5, name: "LE General Discoverable Mode with BR/EDR Not Supported (controller)" }
];

/** The types of the advertising data that hold a list of UUIDs. */
const UUID_LIST_TYPES: Record<number, { size: number; complete: boolean }> = {
  0x02: { size: 2, complete: false },
  0x03: { size: 2, complete: true },
  0x04: { size: 4, complete: false },
  0x05: { size: 4, complete: true },
  0x06: { size: 16, complete: false },
  0x07: { size: 16, complete: true },
  0x14: { size: 2, complete: false },
  0x15: { size: 16, complete: false },
  0x1f: { size: 4, complete: false }
};

/** The types of the advertising data that hold the data of a service. */
const SERVICE_DATA_TYPES: Record<number, number> = { 0x16: 2, 0x20: 4, 0x21: 16 };

/** The commands of the host controller interface. */
const HCI_COMMANDS: Record<number, string> = {
  0x0401: "Inquiry",
  0x0403: "Inquiry Cancel",
  0x0405: "Create Connection",
  0x0406: "Disconnect",
  0x0409: "Accept Connection Request",
  0x0419: "Remote Name Request",
  0x041b: "Read Remote Supported Features",
  0x041d: "Read Remote Extended Features",
  0x041f: "Read Remote Version Information",
  0x0420: "Read Clock Offset",
  0x0428: "Set Event Mask",
  0x0429: "Reset",
  0x042d: "Read Local Version Information",
  0x0430: "Read Local Supported Commands",
  0x0433: "Read Local Supported Features",
  0x0434: "Read Local Extended Features",
  0x043d: "Write Extended Inquiry Response",
  0x043e: "Read Extended Inquiry Response",
  0x0440: "Read Secure Connections Host Supported",
  0x0441: "Write Secure Connections Host Supported",
  0x044d: "Read Extended Inquiry Response Data",
  0x2001: "LE Set Event Mask",
  0x2002: "LE Read Buffer Size",
  0x2003: "LE Read Local Supported Features",
  0x2005: "LE Set Random Address",
  0x2006: "LE Set Advertising Parameters",
  0x2007: "LE Read Advertising Physical Channel TX Power",
  0x2008: "LE Set Advertising Data",
  0x2009: "LE Set Scan Response Data",
  0x200a: "LE Set Advertise Enable",
  0x200b: "LE Set Scan Parameters",
  0x200c: "LE Set Scan Enable",
  0x200d: "LE Create Connection",
  0x200e: "LE Create Connection Cancel",
  0x200f: "LE Read White List Size",
  0x2010: "LE Clear White List",
  0x2011: "LE Add Device To White List",
  0x2012: "LE Remove Device From White List",
  0x2013: "LE Connection Update",
  0x2014: "LE Set Host Channel Classification",
  0x2015: "LE Read Channel Map",
  0x2016: "LE Read Remote Features",
  0x2017: "LE Encrypt",
  0x2018: "LE Rand",
  0x2019: "LE Start Encryption",
  0x201a: "LE Long Term Key Request Reply",
  0x201b: "LE Long Term Key Request Negative Reply",
  0x201c: "LE Read Supported States",
  0x201d: "LE Long Term Key Request",
  0x201e: "LE Read Local Version Information",
  0x201f: "LE Read Buffer Size",
  0x2020: "LE Read Buffer Size",
  0x2021: "LE Read Local Supported Features",
  0x2022: "LE Set Data Length",
  0x2023: "LE Read Suggested Default Data Length",
  0x2024: "LE Write LE Host Support",
  0x2025: "LE Set Default PHY",
  0x2026: "LE Set PHY",
  0x2027: "LE Set Advertising Parameters",
  0x2028: "LE Set Advertising Data",
  0x2029: "LE Set Scan Response Data",
  0x202a: "LE Set Advertise Enable",
  0x202b: "LE Set Scan Parameters",
  0x202c: "LE Set Scan Enable",
  0x202d: "LE Create Connection",
  0x202e: "LE Create Connection Cancel",
  0x202f: "LE Read Number of Supported Advertising Sets",
  0x2030: "LE Remove Advertising Set",
  0x2031: "LE Clear Advertising Sets",
  0x2032: "LE Set Advertising Set",
  0x2033: "LE Set Advertising Enable",
  0x2034: "LE Set Periodic Advertising Parameters",
  0x2035: "LE Set Periodic Advertising Data",
  0x2036: "LE Set Periodic Scan Response Data",
  0x2037: "LE Set Periodic Advertising Enable",
  0x2038: "LE Set Extended Scan Parameters",
  0x2039: "LE Set Extended Scan Enable",
  0x203a: "LE Extended Create Connection",
  0x203b: "LE Extended Create Connection Cancel",
  0x203c: "LE Set Periodic Advertising Response Enable",
  0x203d: "LE Periodic Advertising Response Disable",
  0x203e: "LE Set Privacy",
  0x203f: "LE Set Privacy Address Timeout",
  0x2040: "LE Set Address Resolution Enable",
  0x2041: "LE Read Address Resolution Enable",
  0x2042: "LE Read Resolvable Private Address Only",
  0x2043: "LE Read Resolvable Private Address Only",
  0x2044: "LE Clear Resolvable Private Address",
  0x2045: "LE Read Resolvable Private Address",
  0x2046: "LE Read Maximum Data Length",
  0x2047: "LE Read Buffer Size",
  0x2048: "LE Read ISO Buffer Size",
  0x2049: "LE Read ISO Channel Map",
  0x204a: "LE Set Data Length",
  0x204b: "LE Read Suggested Default Data Length",
  0x204c: "LE Write LE Host Support",
  0x204d: "LE Set Default PHY",
  0x204e: "LE Set PHY",
  0x204f: "LE Set Maximum Transmit Power",
  0x2050: "LE Read RF Power Index",
  0x0fc1: "Read Extended Inquiry Response",
  0x0fc2: "Write Extended Inquiry Response",
  0x1001: "Poll",
  0x1003: "Set Scan Mode",
  0x1005: "Create Connection",
  0x1009: "Accept Connection Request",
  0x100b: "Link Key Request Reply",
  0x100d: "Link Key Request Negative Reply",
  0x1011: "Authentication Requested",
  0x1013: "Set Connection Encryption",
  0x1015: "Change Connection Link Key",
  0x1017: "Master Link Key",
  0x1019: "Remote Name Request",
  0x101b: "Read Remote Supported Features",
  0x101d: "Read Remote Extended Features",
  0x101f: "Read Remote Version Information",
  0x1021: "Read Clock Offset",
  0x1023: "Read LMP Handle",
  0x1027: "Setup Synchronous Connection",
  0x1029: "Setup Synchronous Connection",
  0x102b: "Setup Synchronous Connection",
  0x102d: "Setup Synchronous Connection",
  0x102f: "Setup Synchronous Connection",
  0x1031: "Setup Synchronous Connection",
  0x1033: "Setup Synchronous Connection",
  0x1035: "Setup Synchronous Connection",
  0x1037: "Setup Synchronous Connection",
  0x1039: "IO Capability Request Reply",
  0x103b: "User Confirmation Request Reply",
  0x103d: "User Confirmation Request Negative Reply",
  0x103f: "User Passkey Request Reply",
  0x1041: "User Passkey Request Negative Reply",
  0x1043: "Remote OOB Data Request Reply",
  0x1045: "Remote OOB Data Request Negative Reply",
  0x1047: "IO Capability Request Negative Reply",
  0x1049: "Enhanced Setup Synchronous Connection",
  0x104b: "Enhanced Setup Synchronous Connection",
  0x104d: "Enhanced Setup Synchronous Connection",
  0x104f: "Enhanced Setup Synchronous Connection",
  0x1051: "Enhanced Setup Synchronous Connection",
  0x1053: "Enhanced Setup Synchronous Connection",
  0x1055: "Enhanced Setup Synchronous Connection",
  0x1057: "Enhanced Setup Synchronous Connection",
  0x1059: "Enhanced Setup Synchronous Connection",
  0x1061: "Set Secure Connections Host Support",
  0x1063: "Read Secure Connections Host Support",
  0x1065: "Set IO Capability",
  0x1067: "Set Authentication Requirements",
  0x1069: "Set Secure Connections Test Mode",
  0x106b: "Read Secure Connections Host Support",
  0x106d: "Set Encryption Key Size Limit",
  0x0807: "LE Set Extended Adv Timeout",
  0x0809: "LE Read Number of Supported Advertising Sets",
  0x080a: "LE Remove Advertising Set",
  0x080b: "LE Clear Advertising Sets",
  0x080c: "LE Set Advertising Set",
  0x080d: "LE Set Advertising Enable",
  0x080e: "LE Set Periodic Advertising Parameters",
  0x080f: "LE Set Periodic Advertising Data",
  0x0810: "LE Set Periodic Scan Response Data",
  0x0811: "LE Set Periodic Advertising Enable",
  0x0812: "LE Set Extended Scan Parameters",
  0x0813: "LE Set Extended Scan Enable",
  0x0814: "LE Extended Create Connection",
  0x0815: "LE Extended Create Connection Cancel",
  0x0816: "LE Periodic Advertising Response Enable",
  0x0817: "LE Periodic Advertising Response Disable",
  0x0818: "LE Set Privacy",
  0x0819: "LE Set Privacy Address Timeout",
  0x081a: "LE Set Address Resolution Enable",
  0x081b: "LE Read Address Resolution Enable",
  0x081c: "LE Read Resolvable Private Address Only",
  0x081d: "LE Read Resolvable Private Address Only",
  0x081e: "LE Clear Resolvable Private Address",
  0x081f: "LE Read Resolvable Private Address",
  0x0820: "LE Read Maximum Data Length",
  0x0821: "LE Read Buffer Size",
  0x0822: "LE Read ISO Buffer Size",
  0x0823: "LE Read ISO Channel Map",
  0x0824: "LE Set Data Length",
  0x0825: "LE Read Suggested Default Data Length",
  0x0826: "LE Write LE Host Support",
  0x0827: "LE Set Default PHY",
  0x0828: "LE Set PHY",
  0x0829: "LE Set Maximum Transmit Power",
  0x082a: "LE Read RF Power Index"
};

/** The events of the host controller interface. */
const HCI_EVENTS: Record<number, string> = {
  0x01: "Inquiry Complete",
  0x02: "Inquiry Result",
  0x03: "Connection Complete",
  0x04: "Connection Request",
  0x05: "Disconnection Complete",
  0x06: "Authentication Complete",
  0x07: "Remote Name Request Complete",
  0x08: "Encryption Change",
  0x09: "Change Connection Link Key Complete",
  0x0a: "Read Remote Supported Features Complete",
  0x0b: "Read Remote Version Information Complete",
  0x0c: "QoS Setup Complete",
  0x0d: "Command Complete",
  0x0e: "Command Status",
  0x0f: "Hardware Error",
  0x10: "Role Change",
  0x11: "Number of Completed Packets",
  0x12: "Mode Change",
  0x13: "Return Link Keys",
  0x14: "PIN Code Request",
  0x16: "PIN Code Request Negative Reply",
  0x17: "Link Key Request",
  0x18: "Link Key Request Negative Reply",
  0x1c: "Data Buffer Size",
  0x1d: "Max Slots Change",
  0x1e: "Read Clock Offset Complete",
  0x20: "Enhanced Setup Synchronous Connection Complete",
  0x21: "Read Remote Extended Features Complete",
  0x22: "Synchronous Connection Complete",
  0x23: "Synchronous Connection Changed",
  0x2c: "Extended Inquiry Result",
  0x2d: "Encryption Key Refresh Complete",
  0x2e: "IO Capability Request",
  0x2f: "IO Capability Response",
  0x30: "User Confirmation Request",
  0x31: "User Passkey Request",
  0x32: "Remote OOB Data Request",
  0x33: "Simple Pairing Complete",
  0x34: "Link Supervision Timeout Changed",
  0x36: "Enhanced Flush Complete",
  0x3e: "LE Meta Event"
};

/** The subevents of the meta event of the low energy. */
const HCI_LE_SUBEVENTS: Record<number, string> = {
  0x01: "LE Connection Complete",
  0x02: "LE Advertising Report",
  0x03: "LE Connection Update Complete",
  0x04: "LE Read Remote Features Complete",
  0x05: "LE Long Term Key Request",
  0x06: "LE Remote Connection Parameter Request",
  0x07: "LE Data Length Change",
  0x0a: "LE Enhanced Connection Complete",
  0x0b: "LE Directed Advertising Report",
  0x0c: "LE PHY Update Complete",
  0x0d: "LE Extended Advertising Report",
  0x0e: "LE Periodic Advertising Sync Established",
  0x0f: "LE Periodic Advertising Report",
  0x10: "LE Periodic Advertising Sync Lost",
  0x11: "LE Scan Request Received",
  0x12: "LE Channel Selection Algorithm",
  0x13: "LE CIS Established",
  0x14: "LE CIS Request"
};

/** The types of the reports of the advertising. */
const ADVERTISING_EVENT_TYPES: Record<number, string> = {
  0x00: "Connectable undirected advertising",
  0x01: "Connectable directed advertising",
  0x02: "Scannable undirected advertising",
  0x03: "Non-connectable undirected advertising",
  0x04: "Scan response"
};

/** The error codes of the host controller interface. */
const HCI_ERRORS: Record<number, string> = {
  0x00: "Success",
  0x01: "Unknown HCI Command",
  0x02: "Unknown Connection Identifier",
  0x03: "Hardware Failure",
  0x04: "Page Timeout",
  0x05: "Authentication Failure",
  0x06: "PIN or Key Missing",
  0x07: "Memory Capacity Exceeded",
  0x08: "Connection Timeout",
  0x09: "Connection Limit Exceeded",
  0x0a: "Synchronous Connection Limit To A Device Exceeded",
  0x0b: "Connection Already Exists",
  0x0c: "Command Disallowed",
  0x0d: "Connection Rejected due to Limited Resources",
  0x0e: "Connection Rejected due to Security Reasons",
  0x0f: "Connection Rejected due to Unacceptable BD_ADDR",
  0x10: "Connection Accepted Timeout Exceeded",
  0x11: "Unsupported Feature or Parameter Value",
  0x12: "Invalid HCI Command Parameters",
  0x13: "Remote User Terminated Connection",
  0x14: "Remote Device Terminated due to Low Resources",
  0x15: "Remote Device Terminated due to Power Off",
  0x16: "Connection Terminated By Local Host",
  0x17: "Repeated Attempts",
  0x18: "Pairing Not Allowed",
  0x19: "Unknown LMP PDU",
  0x1a: "Unsupported Remote Feature",
  0x1b: "SCO Offset Rejected",
  0x1c: "SCO Interval Rejected",
  0x1d: "SCO Air Mode Rejected",
  0x1e: "Invalid LMP Parameters",
  0x1f: "Unspecified Error",
  0x20: "Unsupported LMP Parameter Value",
  0x21: "Role Change Not Allowed",
  0x22: "LL Response Timeout",
  0x23: "LMP Error Transaction Collision",
  0x24: "LMP PDU Not Allowed",
  0x25: "Encryption Mode Not Acceptable",
  0x26: "Link Key cannot be Changed",
  0x27: "Requested QoS Not Supported",
  0x28: "Instant Passed",
  0x29: "Pairing With Unit Key Not Supported",
  0x2a: "Different Transaction Collision",
  0x2b: "Reserved for Future Use",
  0x2c: "QoS Unacceptable Parameter",
  0x2d: "QoS Rejected",
  0x2e: "Channel Classification Not Supported",
  0x2f: "Insufficient Security",
  0x30: "Parameter Out Of Mandatory Range",
  0x32: "Role Switch Pending",
  0x34: "Reserved Slot Violation",
  0x35: "Role Switch Failed",
  0x36: "Extended Inquiry Response Too Large",
  0x37: "Secure Simple Pairing Not Supported By Host",
  0x38: "Host Busy - Pairing",
  0x39: "Connection Rejected due to No Suitable Channel Found",
  0x3a: "Controller Busy",
  0x3b: "Unacceptable Connection Parameters",
  0x3c: "Advertising Timeout",
  0x3d: "Connection Terminated due to MIC Failure",
  0x3e: "Connection Failed to be Established",
  0x3f: "MAC Connection Failed",
  0x40: "Coarse Clock Adjustment Rejected"
};

/** The PDUs of the protocol of the attribute. */
const ATT_OPCODES: Record<number, string> = {
  0x01: "Error Response",
  0x02: "Exchange MTU Request",
  0x03: "Exchange MTU Response",
  0x04: "Find Information Request",
  0x05: "Find Information Response",
  0x06: "Find By Type Value Request",
  0x07: "Find By Type Value Response",
  0x08: "Read By Type Request",
  0x09: "Read By Type Response",
  0x0a: "Read Request",
  0x0b: "Read Response",
  0x0c: "Read Blob Request",
  0x0d: "Read Blob Response",
  0x0e: "Read Multiple Request",
  0x0f: "Read Multiple Response",
  0x10: "Read By Group Type Request",
  0x11: "Read By Group Type Response",
  0x12: "Write Request",
  0x13: "Write Response",
  0x14: "Prepare Write Request",
  0x15: "Prepare Write Response",
  0x16: "Execute Write Request",
  0x17: "Execute Write Response",
  0x18: "Handle Value Notification",
  0x19: "Handle Value Indication",
  0x1a: "Handle Value Confirmation",
  0x1b: "Read Multiple Variable Request",
  0x1c: "Read Multiple Variable Response",
  0x1d: "Multiple Handle Value Notification",
  0x1e: "Multiple Handle Value Confirmation",
  0x1f: "Write Command",
  0x20: "Read By Group Type Request",
  0x21: "Read By Group Type Response",
  0x23: "Read Multiple Variable Request",
  0xd2: "Write Multiple Variable Request",
  0xd3: "Write Multiple Variable Response"
};

/** The error codes of the protocol of the attribute. */
const ATT_ERRORS: Record<number, string> = {
  0x01: "Invalid Handle",
  0x02: "Read Not Permitted",
  0x03: "Write Not Permitted",
  0x04: "Invalid PDU",
  0x05: "Insufficient Authentication",
  0x06: "Request Not Supported",
  0x07: "Invalid Offset",
  0x08: "Insufficient Authorization",
  0x09: "Prepare Queue Full",
  0x0a: "Attribute Not Found",
  0x0b: "Attribute Not Long",
  0x0c: "Insufficient Encryption Key Size",
  0x0d: "Invalid Attribute Value Length",
  0x0e: "Unlikely Error",
  0x0f: "Insufficient Encryption",
  0x10: "Unsupported Group Type",
  0x11: "Insufficient Resources",
  0x12: "Database Out Of Sync",
  0x13: "Value Not Allowed"
};

/** The properties of the characteristics of the GATT. */
const CHARACTERISTIC_PROPERTIES: Array<{ bit: number; name: string }> = [
  { bit: 0, name: "Broadcast" },
  { bit: 1, name: "Read" },
  { bit: 2, name: "Write Without Response" },
  { bit: 3, name: "Write" },
  { bit: 4, name: "Notify" },
  { bit: 5, name: "Indicate" },
  { bit: 6, name: "Authenticated Signed Writes" },
  { bit: 7, name: "Extended Properties" }
];

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

/** Reads the input as hexadecimal or as Base64. */
function decodeInput(value: string): Uint8Array {
  const text = value.trim();
  if (!text) throw new InspectionError("The payload is empty.");
  const compact = text.replace(/\s+/gu, "");
  if (/^[0-9a-fA-F]+$/u.test(compact) && compact.length % 2 === 0) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  const binary = atob(compact.replace(/-/gu, "+").replace(/_/gu, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/** Formats an address of the Bluetooth. */
function formatAddress(bytes: Uint8Array, littleEndian: boolean): string {
  const ordered = littleEndian ? Array.from(bytes).reverse() : Array.from(bytes);
  return ordered.map((value) => value.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

/** Expands a UUID of 16 or 32 bits with the base UUID of the Bluetooth SIG. */
function expandUuid(value: number, size: number): string {
  if (size === 2) return `0000${value.toString(16).padStart(4, "0").toUpperCase()}-0000-1000-8000-00805F9B34FB`;
  if (size === 4) return `${value.toString(16).padStart(8, "0").toUpperCase()}-0000-1000-8000-00805F9B34FB`;
  return BASE_UUID;
}

/** Reads a UUID of 128 bits in the little endian order of the advertising data. */
function readUuid128(bytes: Uint8Array): string {
  const reversed = Array.from(bytes).reverse();
  const hex = reversed.map((value) => value.toString(16).padStart(2, "0")).join("").toUpperCase();
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** The name of a UUID of the GATT. */
function uuidName(uuid: string): string | undefined {
  if (uuid.startsWith("0000")) {
    const short = Number.parseInt(uuid.slice(4, 8), 16);
    return BLE_SERVICE_UUIDS[short] ?? BLE_CHARACTERISTIC_UUIDS[short];
  }
  return undefined;
}

/**
 * Decodes the structures of the advertising data.
 */
export function parseAdvertisingPayload(data: Uint8Array, rssi?: number): AdvertisingPayload {
  const structures: AdvertisingStructure[] = [];
  const flags: string[] = [];
  const names: string[] = [];
  const services: Array<{ uuid: string; name?: string }> = [];
  const manufacturerData: Array<{ companyId: number; company?: string; data: string }> = [];
  const serviceData: Array<{ uuid: string; name?: string; data: string }> = [];
  let txPower: number | undefined;
  let complete = true;
  let offset = 0;

  while (offset < data.length) {
    const length = data[offset];
    if (length === 0) {
      offset += 1;
      continue;
    }
    if (offset + 1 + length > data.length) {
      complete = false;
      structures.push({
        offset,
        length,
        type: data[offset + 1] ?? -1,
        typeName: "Truncated structure",
        data: toHex(data.slice(offset + 1))
      });
      break;
    }
    const type = data[offset + 1];
    const value = data.slice(offset + 2, offset + 1 + length);
    const structure: AdvertisingStructure = {
      offset,
      length,
      type,
      typeName: BLE_AD_TYPES[type] ?? `Unknown type 0x${type.toString(16).padStart(2, "0")}`,
      data: toHex(value)
    };

    const list = UUID_LIST_TYPES[type];
    if (list) {
      const uuids: Array<{ uuid: string; name?: string }> = [];
      for (let index = 0; index + list.size <= value.length; index += list.size) {
        const raw =
          list.size === 2
            ? value[index] | (value[index + 1] << 8)
            : list.size === 4
              ? (value[index] | (value[index + 1] << 8) | (value[index + 2] << 16) | (value[index + 3] << 24)) >>> 0
              : 0;
        const uuid = list.size === 16 ? readUuid128(value.slice(index, index + 16)) : expandUuid(raw, list.size);
        uuids.push({ uuid, ...(uuidName(uuid) ? { name: uuidName(uuid) } : {}) });
      }
      if (value.length % list.size !== 0) {
        structure.detail = { problem: "The list of the UUIDs does not hold a whole number of entries." };
      }
      structure.detail = { ...(structure.detail ?? {}), complete: list.complete, uuids };
      services.push(...uuids);
    } else if (type === 0x01) {
      const bits = value[0] ?? 0;
      const names = AD_FLAGS.filter((flag) => (bits & (1 << flag.bit)) !== 0).map((flag) => flag.name);
      flags.push(...names);
      structure.detail = { value: bits, flags: names };
    } else if (type === 0x08 || type === 0x09) {
      const name = new TextDecoder().decode(value);
      names.push(name);
      structure.detail = { name, shortened: type === 0x08 };
    } else if (type === 0x0a) {
      txPower = value.length > 0 ? (value[0] << 24) >> 24 : undefined;
      structure.detail = { txPower };
    } else if (type === 0x19) {
      const category = value.length >= 2 ? value[0] | (value[1] << 8) : undefined;
      structure.detail = {
        category,
        categoryName: category === undefined ? undefined : BLE_APPEARANCE_CATEGORIES[category]
      };
    } else if (type === 0xff) {
      const companyId = value.length >= 2 ? value[0] | (value[1] << 8) : undefined;
      const company = companyId === undefined ? undefined : BLE_COMPANY_IDS[companyId];
      if (companyId !== undefined) {
        manufacturerData.push({
          companyId,
          ...(company ? { company } : {}),
          data: toHex(value.slice(2))
        });
      }
      structure.detail = {
        companyId,
        ...(company ? { company } : {}),
        data: toHex(value.slice(2))
      };
    } else if (SERVICE_DATA_TYPES[type] !== undefined) {
      const size = SERVICE_DATA_TYPES[type];
      const uuid = size === 16 ? readUuid128(value.slice(0, 16)) : expandUuid(readLittleEndian(value, 0, size), size);
      const name = uuidName(uuid);
      serviceData.push({ uuid, ...(name ? { name } : {}), data: toHex(value.slice(size)) });
      structure.detail = { uuid, ...(name ? { name } : {}), data: toHex(value.slice(size)) };
    } else if (type === 0x24) {
      const uriType = value[0];
      structure.detail = { uriType, uri: new TextDecoder().decode(value.slice(1)) };
    } else if (type === 0x12) {
      const minimum = value.length >= 2 ? value[0] | (value[1] << 8) : undefined;
      const maximum = value.length >= 4 ? value[2] | (value[3] << 8) : undefined;
      structure.detail = {
        minimumIntervalMs: minimum === undefined ? undefined : minimum * 0.625,
        maximumIntervalMs: maximum === undefined ? undefined : maximum * 0.625
      };
    }

    structures.push(structure);
    offset += 1 + length;
  }

  return { structures, ...(flags.length ? { flags } : {}), names, services, manufacturerData, serviceData, ...(txPower === undefined ? {} : { txPower }), ...(rssi === undefined ? {} : { rssi }), complete };
}

/** Reads a little endian number. */
function readLittleEndian(bytes: Uint8Array, offset: number, size: number): number {
  let value = 0;
  for (let index = 0; index < size; index += 1) value += (bytes[offset + index] ?? 0) * 2 ** (8 * index);
  return value;
}

/** A packet of the host controller interface. */
export interface HciPacket {
  index: number;
  kind: "command" | "acl" | "sco" | "event";
  direction?: "host to controller" | "controller to host";
  opcode?: number;
  name?: string;
  ogf?: string;
  ocf?: string;
  eventCode?: number;
  eventName?: string;
  subevent?: number;
  subeventName?: string;
  status?: number;
  statusName?: string;
  handle?: number;
  address?: string;
  addressType?: string;
  rssi?: number;
  length: number;
  parameters?: string;
  data?: unknown;
  advertising?: AdvertisingPayload;
  problem?: string;
}

const OGF_NAMES: Record<number, string> = {
  0x01: "Link Control",
  0x02: "Link Policy",
  0x03: "Controller and Baseband",
  0x04: "Informational Parameters",
  0x05: "Status Parameters",
  0x06: "Testing",
  0x07: "Reserved",
  0x08: "LE Controller",
  0x09: "Reserved",
  0x0c: "Reserved",
  0x0f: "Reserved"
};

/**
 * Decodes a packet of the host controller interface.
 */
export function parseHciPacket(data: Uint8Array, index = 0): HciPacket {
  const type = data[0];
  if (type === undefined) throw new InspectionError("The packet is empty.");
  if (type === 0x01) {
    const opcode = data[1] | (data[2] << 8);
    const length = data[3] ?? 0;
    const ogf = opcode >> 10;
    const ocf = opcode & 0x03ff;
    const packet: HciPacket = {
      index,
      kind: "command",
      direction: "host to controller",
      opcode,
      name: HCI_COMMANDS[opcode] ?? `Unknown command 0x${opcode.toString(16).padStart(4, "0")}`,
      ogf: `0x${ogf.toString(16).padStart(2, "0")} ${OGF_NAMES[ogf] ?? "Reserved"}`,
      ocf: `0x${ocf.toString(16).padStart(3, "0")}`,
      length,
      parameters: toHex(data.slice(4, 4 + length))
    };
    if (data.length < 4 + length) packet.problem = "The packet holds fewer bytes than its length announces.";
    return packet;
  }
  if (type === 0x02) {
    const handle = data[1] | (data[2] << 8);
    const flags = data[3] ?? 0;
    const length = data[4] | (data[5] << 8);
    const packet: HciPacket = {
      index,
      kind: "acl",
      direction: flags & 0x01 ? "host to controller" : "controller to host",
      handle: handle & 0x0fff,
      length,
      parameters: toHex(data.slice(6, 6 + length))
    };
    if (data.length < 6 + length) packet.problem = "The packet holds fewer bytes than its length announces.";
    return packet;
  }
  if (type === 0x03) {
    const length = data[4] ?? 0;
    return {
      index,
      kind: "sco",
      direction: "controller to host",
      length,
      parameters: toHex(data.slice(5, 5 + length))
    };
  }
  if (type === 0x04) {
    const eventCode = data[1] ?? 0;
    const length = data[2] ?? 0;
    const packet: HciPacket = {
      index,
      kind: "event",
      direction: "controller to host",
      eventCode,
      eventName: HCI_EVENTS[eventCode] ?? `Unknown event 0x${eventCode.toString(16).padStart(2, "0")}`,
      length,
      parameters: toHex(data.slice(3, 3 + length))
    };
    if (data.length < 3 + length) {
      packet.problem = "The event holds fewer bytes than its length announces.";
      return packet;
    }
    const parameters = data.slice(3, 3 + length);
    if (eventCode === 0x3e) {
      packet.subevent = parameters[0];
      packet.subeventName = HCI_LE_SUBEVENTS[parameters[0] ?? -1] ?? `Unknown subevent 0x${(parameters[0] ?? 0).toString(16)}`;
    }
    if (eventCode === 0x0f || eventCode === 0x0e) {
      packet.status = parameters[0];
      packet.statusName = HCI_ERRORS[packet.status] ?? `Unknown status 0x${(packet.status ?? 0).toString(16)}`;
    }
    if (eventCode === 0x0e) {
      packet.opcode = parameters[1] | (parameters[2] << 8);
      packet.name = HCI_COMMANDS[packet.opcode] ?? `Unknown command 0x${packet.opcode.toString(16).padStart(4, "0")}`;
    }
    if (eventCode === 0x3e && (parameters[0] === 0x02 || parameters[0] === 0x0b)) {
      const report = parseAdvertisingReport(parameters.slice(1));
      packet.advertising = report.advertising;
      packet.address = report.address;
      packet.addressType = report.addressType;
      packet.rssi = report.rssi;
      packet.data = report;
      if (report.problem) packet.problem = report.problem;
    }
    if (eventCode === 0x3e && parameters[0] === 0x01) {
      packet.status = parameters[1];
      packet.statusName = HCI_ERRORS[packet.status] ?? `Unknown status 0x${(packet.status ?? 0).toString(16)}`;
      packet.handle = parameters[2] | (parameters[3] << 8);
      packet.addressType = parameters[4] === 0x01 ? "random" : "public";
      packet.address = formatAddress(parameters.slice(5, 11), true);
    }
    return packet;
  }
  throw new InspectionError(`The byte 0x${type.toString(16)} at the start of the packet is not a type of the host controller interface.`);
}

/**
 * Reads the reports of the advertising of the meta event of the low energy.
 */
export interface AdvertisingReport {
  eventType: number;
  eventTypeName: string;
  address: string;
  addressType: string;
  rssi?: number;
  advertising: AdvertisingPayload;
}

export function parseAdvertisingReport(parameters: Uint8Array): {
  count: number;
  reports: AdvertisingReport[];
  address?: string;
  addressType?: string;
  rssi?: number;
  advertising?: AdvertisingPayload;
  problem?: string;
} {
  const count = parameters[0] ?? 0;
  const reports: AdvertisingReport[] = [];
  let offset = 1;
  for (let index = 0; index < count; index += 1) {
    const eventType = parameters[offset];
    const type = parameters[offset + 1];
    const device = parameters.slice(offset + 2, offset + 8);
    const dataLength = parameters[offset + 8];
    const data = parameters.slice(offset + 9, offset + 9 + (dataLength ?? 0));
    const signal = parameters[offset + 9 + (dataLength ?? 0)];
    if (eventType === undefined || dataLength === undefined) {
      return { count, reports, problem: "The report of the advertising ends inside the event." };
    }
    const rssi = signal === undefined ? undefined : (signal << 24) >> 24;
    reports.push({
      eventType,
      eventTypeName: ADVERTISING_EVENT_TYPES[eventType] ?? `Unknown type 0x${eventType.toString(16).padStart(2, "0")}`,
      address: formatAddress(device, true),
      addressType: type === 0x01 ? "random" : "public",
      ...(rssi === undefined ? {} : { rssi }),
      advertising: parseAdvertisingPayload(data, rssi)
    });
    offset += 10 + dataLength;
  }
  const first = reports[0];
  return {
    count,
    reports,
    ...(first ? { address: first.address, addressType: first.addressType, ...(first.rssi === undefined ? {} : { rssi: first.rssi }), advertising: first.advertising } : {})
  };
}

/**
 * Reads the log of the packets in the format `btsnoop` that Android and the
 * tools of the Bluetooth SIG write.
 */
export function parseBtsnoop(data: Uint8Array): { datalink: string; packets: HciPacket[]; problems: string[] } {
  const problems: string[] = [];
  const magic = toHex(data.slice(0, 8));
  if (magic !== "6274736e6f6f7000") throw new InspectionError("The log does not start with the signature of the format btsnoop.");
  const version = readBigEndian(data, 8, 4);
  const datalink = readBigEndian(data, 12, 4);
  const names: Record<number, string> = {
    1001: "HCI UART (H4)",
    1002: "HCI BCSP",
    2000: "HCI USB",
    2001: "HCI UART (H4) with the flag of the direction"
  };
  const packets: HciPacket[] = [];
  let offset = 16;
  let index = 0;
  while (offset + 24 <= data.length) {
    const originalLength = readBigEndian(data, offset, 4);
    const includedLength = readBigEndian(data, offset + 4, 4);
    const flags = readBigEndian(data, offset + 8, 4);
    const dropped = readBigEndian(data, offset + 12, 4);
    const timestamp = readBigEndian(data, offset + 16, 8);
    const record = data.slice(offset + 24, offset + 24 + includedLength);
    offset += 24 + includedLength;
    if (dropped > 0) problems.push(`The record ${index + 1} announces ${dropped} dropped bytes.`);
    if (record.length < includedLength) {
      problems.push(`The record ${index + 1} ends inside the log.`);
      break;
    }
    try {
      const packet = parseHciPacket(record, index);
      packets.push({
        ...packet,
        ...(timestamp === undefined ? {} : {})
      });
      // The format counts the microseconds since the first of January of the
      // year zero, the epoch of the ticks of .NET, and not since 1970.
      const time = new Date((timestamp - 62135596800000000) / 1000);
      if (!Number.isNaN(time.getTime())) packets[packets.length - 1].data = { ...(asPlainObject(packet.data) ?? {}), timestamp: time.toISOString() };
    } catch (cause) {
      problems.push(`The record ${index + 1} could not be read: ${cause instanceof Error ? cause.message : String(cause)}`);
    }
    index += 1;
  }
  if (offset < data.length) problems.push("The log ends inside a record.");
  return { datalink: names[datalink] ?? `Unknown data link ${datalink}`, packets, problems };
}

/** Reads a big endian number. */
function readBigEndian(data: Uint8Array, offset: number, size: number): number {
  let value = 0;
  for (let index = 0; index < size; index += 1) value = value * 256 + (data[offset + index] ?? 0);
  return value;
}

/** Returns the value as a plain object. */
function asPlainObject(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

/**
 * Decodes the PDUs of the protocol of the attribute.
 */
export function parseAttPdu(data: Uint8Array): {
  opcode: number;
  name: string;
  error?: string;
  handle?: number;
  endHandle?: number;
  uuid?: string;
  uuidName?: string;
  mtu?: number;
  offset?: number;
  value?: string;
  properties?: string[];
  services?: Array<{ handle: number; endHandle: number; uuid: string; name?: string }>;
  characteristics?: Array<{ handle: number; properties: string[]; valueHandle: number; uuid: string; name?: string }>;
} {
  const opcode = data[0] ?? 0;
  const name = ATT_OPCODES[opcode] ?? `Unknown opcode 0x${opcode.toString(16).padStart(2, "0")}`;
  const result: ReturnType<typeof parseAttPdu> = { opcode, name };

  if (opcode === 0x01) {
    result.error = ATT_ERRORS[data[1] ?? 0] ?? `Unknown error 0x${(data[1] ?? 0).toString(16)}`;
    result.handle = data[2] | (data[3] << 8);
    return result;
  }
  if (opcode === 0x02 || opcode === 0x03) {
    result.mtu = data[1] | (data[2] << 8);
    return result;
  }
  if (opcode === 0x04) {
    result.handle = data[1] | (data[2] << 8);
    result.endHandle = data[3] | (data[4] << 8);
    return result;
  }
  if (opcode === 0x05) {
    const format = data[1];
    result.handle = data[2] | (data[3] << 8);
    result.endHandle = data[4] | (data[5] << 8);
    if (format === 0x01) {
      const services: Array<{ handle: number; endHandle: number; uuid: string; name?: string }> = [];
      for (let offset = 6; offset + 4 <= data.length; offset += 4) {
        services.push({
          handle: data[offset] | (data[offset + 1] << 8),
          endHandle: data[offset + 2] | (data[offset + 3] << 8),
          uuid: readUuid(data, offset + 4, 2)
        });
      }
      result.services = services;
    } else if (format === 0x02) {
      const characteristics: Array<{ handle: number; properties: string[]; valueHandle: number; uuid: string; name?: string }> = [];
      for (let offset = 6; offset + 5 <= data.length; offset += 4) {
        characteristics.push({
          handle: data[offset] | (data[offset + 1] << 8),
          properties: [],
          valueHandle: data[offset + 2] | (data[offset + 3] << 8),
          uuid: readUuid(data, offset + 4, 2)
        });
      }
      result.characteristics = characteristics;
    }
    return result;
  }
  if (opcode === 0x06 || opcode === 0x08 || opcode === 0x10) {
    result.handle = data[1] | (data[2] << 8);
    result.endHandle = data[3] | (data[4] << 8);
    if (opcode === 0x06) result.uuid = readUuid(data, 5, 2);
    if (opcode === 0x08) result.uuid = readUuid(data, 5, 2);
    if (opcode === 0x10) result.uuid = readUuid(data, 5, 2);
    return result;
  }
  if (opcode === 0x07) {
    const services: Array<{ handle: number; endHandle: number; uuid: string; name?: string }> = [];
    for (let offset = 1; offset + 4 <= data.length; offset += 4) {
      services.push({
        handle: data[offset] | (data[offset + 1] << 8),
        endHandle: data[offset + 2] | (data[offset + 3] << 8),
        uuid: readUuid(data, offset + 4, 2)
      });
    }
    result.services = services;
    return result;
  }
  if (opcode === 0x09) {
    const length = data[1] ?? 0;
    const characteristics: Array<{ handle: number; properties: string[]; valueHandle: number; uuid: string; name?: string }> = [];
    for (let offset = 2; offset + length <= data.length; offset += length) {
      const properties = data[offset + 2] ?? 0;
      const uuid = readUuid(data, offset + 5, 2);
      characteristics.push({
        handle: data[offset] | (data[offset + 1] << 8),
        properties: CHARACTERISTIC_PROPERTIES.filter((property) => (properties & (1 << property.bit)) !== 0).map((property) => property.name),
        valueHandle: data[offset + 3] | (data[offset + 4] << 8),
        uuid,
        ...(uuidName(uuid) ? { name: uuidName(uuid) } : {})
      });
    }
    result.characteristics = characteristics;
    return result;
  }
  if (opcode === 0x11) {
    const length = data[1] ?? 0;
    const services: Array<{ handle: number; endHandle: number; uuid: string; name?: string }> = [];
    for (let offset = 2; offset + length <= data.length; offset += length) {
      const uuid = readUuid(data, offset + 4, 2);
      services.push({
        handle: data[offset] | (data[offset + 1] << 8),
        endHandle: data[offset + 2] | (data[offset + 3] << 8),
        uuid,
        ...(uuidName(uuid) ? { name: uuidName(uuid) } : {})
      });
    }
    result.services = services;
    return result;
  }
  if (opcode === 0x0a || opcode === 0x0c) {
    result.handle = data[1] | (data[2] << 8);
    result.offset = data[3] | (data[4] << 8);
    return result;
  }
  if (opcode === 0x0b || opcode === 0x0d) {
    result.handle = data[1] | (data[2] << 8);
    result.offset = data[3] | (data[4] << 8);
    result.value = toHex(data.slice(5));
    return result;
  }
  if (opcode === 0x0e || opcode === 0x1f) {
    const handles: number[] = [];
    for (let offset = 1; offset + 2 <= data.length; offset += 2) handles.push(data[offset] | (data[offset + 1] << 8));
    result.handle = handles[0];
    result.value = handles.map((handle) => handle.toString(16).padStart(4, "0")).join(" ");
    return result;
  }
  if (opcode === 0x12 || opcode === 0x16) {
    result.handle = data[1] | (data[2] << 8);
    result.value = toHex(data.slice(3));
    return result;
  }
  if (opcode === 0x14 || opcode === 0x15) {
    result.handle = data[1] | (data[2] << 8);
    result.offset = data[3] | (data[4] << 8);
    result.value = toHex(data.slice(5));
    return result;
  }
  if (opcode === 0x18 || opcode === 0x19 || opcode === 0x1a) {
    result.handle = data[1] | (data[2] << 8);
    result.value = toHex(data.slice(3));
    return result;
  }
  return result;
}

/** Reads a UUID of 16 or 128 bits. */
function readUuid(data: Uint8Array, offset: number, size: number): string {
  if (size === 2) {
    const value = data[offset] | (data[offset + 1] << 8);
    return expandUuid(value, 2);
  }
  if (size === 16) return readUuid128(data.slice(offset, offset + 16));
  const value = readLittleEndian(data, offset, size);
  return expandUuid(value, size);
}

/**
 * Inspects the input according to the mode.
 */
export function inspectBle(input: BleInput): InspectionResult {
  if (input.mode === "advertising") return inspectAdvertising(input.payload);
  if (input.mode === "hci") return inspectHci(input.payload);
  return inspectGatt(input.payload);
}

/** Inspects the advertising data. */
function inspectAdvertising(payload: string): InspectionResult {
  const data = decodeInput(payload);
  const parsed = parseAdvertisingPayload(data);
  const findings: Finding[] = [];
  if (!parsed.complete) {
    findings.push(finding("error", "The advertising data ends inside a structure", "The length of the last structure announces more bytes than the payload holds."));
  }
  for (const structure of parsed.structures) {
    if (structure.detail && "problem" in structure.detail) {
      findings.push(finding("warning", `The structure at the offset ${structure.offset} is malformed`, String(structure.detail.problem)));
    }
  }
  if (!parsed.structures.length) {
    findings.push(finding("info", "The payload holds no advertising structure", "The payload holds only the padding of the advertising data."));
  }
  if (parsed.names.length) {
    findings.push(finding("ok", "The payload holds a name", `The local name of the broadcaster is "${parsed.names.join(", ")}".`));
  }
  if (parsed.services.length) {
    findings.push(finding("ok", "The payload holds services", `The broadcaster offers ${parsed.services.length} service UUID.`));
  }
  const unknown = parsed.structures.filter((structure) => structure.typeName.startsWith("Unknown type"));
  if (unknown.length) {
    findings.push(finding("info", "The payload holds a type that the Bluetooth SIG has not assigned", `The types ${unknown.map((structure) => `0x${structure.type.toString(16)}`).join(", ")} are not in the assigned numbers.`));
  }
  return {
    summary: {
      bytes: data.length,
      structures: parsed.structures.length,
      names: parsed.names,
      services: parsed.services.map((service) => service.uuid),
      manufacturerData: parsed.manufacturerData.length,
      serviceData: parsed.serviceData.length,
      txPower: parsed.txPower
    },
    findings,
    data: parsed
  };
}

/** Inspects the packets of the host controller interface. */
function inspectHci(payload: string): InspectionResult {
  const data = decodeInput(payload);
  const findings: Finding[] = [];
  let packets: HciPacket[];
  let format = "a single packet of the host controller interface";

  if (toHex(data.slice(0, 8)) === "6274736e6f6f7000") {
    const log = parseBtsnoop(data);
    packets = log.packets;
    format = `a log in the format btsnoop over ${log.datalink}`;
    for (const problem of log.problems) findings.push(finding("warning", "The log holds a problem", problem));
  } else if (data[0] === 0x01 || data[0] === 0x02 || data[0] === 0x03 || data[0] === 0x04) {
    packets = [parseHciPacket(data)];
  } else {
    throw new InspectionError("The payload starts with neither the type of a packet of the host controller interface nor the signature of a log in the format btsnoop.");
  }

  for (const packet of packets) {
    if (packet.problem) findings.push(finding("error", `The packet ${packet.index + 1} is truncated`, packet.problem));
    if (packet.kind === "command" && packet.name?.startsWith("Unknown command")) {
      findings.push(finding("info", `The packet ${packet.index + 1} holds a command that is not in the table`, `The opcode 0x${(packet.opcode ?? 0).toString(16).padStart(4, "0")} belongs to the group ${packet.ogf}.`));
    }
    if (packet.kind === "event" && packet.eventName?.startsWith("Unknown event")) {
      findings.push(finding("info", `The packet ${packet.index + 1} holds an event that is not in the table`, `The code 0x${(packet.eventCode ?? 0).toString(16).padStart(2, "0")} is not in the table of the events.`));
    }
    if (packet.status !== undefined && packet.status !== 0) {
      findings.push(finding("warning", `The packet ${packet.index + 1} reports the status ${packet.statusName}`, `The status 0x${packet.status.toString(16).padStart(2, "0")} is not the success.`));
    }
  }

  const advertisements = packets.filter((packet) => packet.advertising);
  const reports = packets.flatMap((packet) => {
    const data = asPlainObject(packet.data);
    const list = data?.reports;
    return Array.isArray(list) ? (list as AdvertisingReport[]) : [];
  });
  if (advertisements.length) {
    findings.push(finding("ok", "The capture holds an advertising report", `The controller reported ${reports.length} advertisement in ${advertisements.length} events.`));
  }
  const names = advertisements.flatMap((packet) => packet.advertising?.names ?? []);
  if (names.length) findings.push(finding("ok", "The broadcaster announces a name", `The name of the broadcaster is "${names.join(", ")}".`));

  return {
    summary: {
      format,
      packets: packets.length,
      commands: packets.filter((packet) => packet.kind === "command").length,
      events: packets.filter((packet) => packet.kind === "event").length,
      advertisements: reports.length
    },
    findings,
    data: packets
  };
}

/** Inspects a trace of the protocol of the attribute. */
function inspectGatt(payload: string): InspectionResult {
  const parts = splitPdus(payload);
  const findings: Finding[] = [];
  const pdus = parts.map((part, index) => parseAttPdu(part));
  let mtu = 23;
  const services = new Map<string, { handle: number; endHandle: number; uuid: string; name?: string; characteristics: Array<{ handle: number; valueHandle: number; uuid: string; name?: string; properties: string[] }> }>();

  for (const pdu of pdus) {
    if (pdu.mtu !== undefined && pdu.opcode === 0x03) mtu = pdu.mtu;
  }
  for (const pdu of pdus) {
    for (const service of pdu.services ?? []) {
      services.set(service.uuid, {
        handle: service.handle,
        endHandle: service.endHandle,
        uuid: service.uuid,
        ...(service.name ? { name: service.name } : {}),
        characteristics: []
      });
    }
  }
  for (const pdu of pdus) {
    for (const characteristic of pdu.characteristics ?? []) {
      const owner = [...services.values()].find(
        (service) => characteristic.handle > service.handle && characteristic.handle <= service.endHandle
      );
      const entry = {
        handle: characteristic.handle,
        valueHandle: characteristic.valueHandle,
        uuid: characteristic.uuid,
        ...(characteristic.name ? { name: characteristic.name } : {}),
        properties: characteristic.properties
      };
      if (owner) owner.characteristics.push(entry);
      else {
        const fallback = services.get("00001800-0000-1000-8000-00805F9B34FB");
        if (fallback) fallback.characteristics.push(entry);
      }
    }
  }

  if (!pdus.length) throw new InspectionError("The trace holds no PDU of the protocol of the attribute.");
  const exchanged = pdus.filter((pdu) => pdu.opcode === 0x03);
  if (exchanged.length) {
    findings.push(finding("ok", "The trace holds an exchange of the MTU", `The client and the server agreed on an MTU of ${mtu} bytes.`));
  } else {
    findings.push(finding("info", "The trace holds no exchange of the MTU", "The MTU of the connection stays at the default of 23 bytes."));
  }
  if (!services.size) {
    findings.push(finding("warning", "The trace holds no service", "No PDU of the trace lists the services of the peripheral."));
  } else {
    findings.push(finding("ok", "The trace holds the services of the peripheral", `The peripheral offers ${services.size} service.`));
  }
  const properties = new Set<string>();
  for (const service of services.values()) for (const characteristic of service.characteristics) for (const property of characteristic.properties) properties.add(property);
  if (properties.size) {
    findings.push(finding("ok", "The trace holds the properties of the characteristics", `The characteristics support ${[...properties].join(", ")}.`));
  }
  for (let index = 1; index < pdus.length; index += 1) {
    const previous = pdus[index - 1];
    const current = pdus[index];
    if (previous.opcode === 0x02 && current.opcode !== 0x03) {
      findings.push(finding("warning", "The exchange of the MTU has no answer", "The client asked for the MTU, but the next PDU is not the answer of the server."));
    }
  }
  for (const pdu of pdus) {
    if (pdu.error) findings.push(finding("warning", `The server answered with the error ${pdu.error}`, `The PDU "${pdu.name}" failed.`));
    if (pdu.value && pdu.value.length / 2 > mtu) {
      findings.push(finding("error", "A PDU is longer than the MTU of the connection", `The PDU "${pdu.name}" holds ${pdu.value.length / 2} bytes, but the MTU is ${mtu} bytes.`));
    }
  }

  return {
    summary: {
      pdus: pdus.length,
      mtu,
      services: services.size,
      characteristics: [...services.values()].reduce((total, service) => total + service.characteristics.length, 0)
    },
    findings,
    data: {
      mtu,
      services: [...services.values()],
      pdus
    }
  };
}

/** Splits a trace of the PDUs of the protocol of the attribute. */
function splitPdus(payload: string): Uint8Array[] {
  const text = payload.trim();
  if (!text) return [];
  if (text.startsWith("[")) {
    const parsed = JSON.parse(text) as unknown;
    if (!Array.isArray(parsed)) throw new InspectionError("The list of the PDUs must be an array of hexadecimal strings.");
    return parsed.map((entry) => {
      if (typeof entry !== "string") throw new InspectionError("Every PDU of the list must be a hexadecimal string.");
      return decodeInput(entry);
    });
  }
  return text
    .split(/[\s,;]+/u)
    .filter(Boolean)
    .map((entry) => decodeInput(entry));
}
