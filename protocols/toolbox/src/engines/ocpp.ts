/**
 * Inspector of the messages of the Open Charge Point Protocol, in the
 * versions 1.6J and 2.0.1.
 *
 * A charge point and a management system speak over a WebSocket, and every
 * message is a frame: two bytes of length, then the JSON of the message.
 * When a session fails, the engineer has to answer three questions: which
 * message is it, does its payload follow the schema of the version, and does
 * the order of the messages make sense.
 *
 * The engine decodes the frames, validates the payloads against the schemas
 * of the protocol with the package typed-ocpp, and explains what a session
 * of the protocol must look like: the notification of the arrival, the
 * authorisation, the transaction, the measures, and the end.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type OcppMode = "message" | "session";
export type OcppVersion = "1.6" | "2.0.1";

export interface OcppInput {
  mode: OcppMode;
  version: OcppVersion;
  /** One frame, or one frame per line. */
  payload: string;
}

/** The actions that the management system sends to the charge point, in 1.6J. */
const CSMS_TO_CHARGE_POINT_16 = new Set([
  "CancelReservation",
  "ChangeAvailability",
  "ChangeConfiguration",
  "ClearCache",
  "ClearChargingProfile",
  "GetCompositeSchedule",
  "GetConfiguration",
  "GetDiagnostics",
  "GetLocalListVersion",
  "RemoteStartTransaction",
  "RemoteStopTransaction",
  "ReserveNow",
  "Reset",
  "SendLocalList",
  "TriggerMessage",
  "UnlockConnector",
  "UpdateFirmware"
]);

/** The actions that the management system sends to the charge point, in 2.0.1. */
const CSMS_TO_CHARGE_POINT_20 = new Set([
  "CancelReservation",
  "GetChargingProfile",
  "GetCompositeSchedule",
  "GetTransactionUpdate",
  "ReserveNow",
  "TriggerMessage"
]);

/** The errors of the protocol, and what they mean. */
const CALL_ERRORS: Record<string, string> = {
  NotImplemented: "the charge point does not know the action that was asked of it",
  NotSupported: "the charge point knows the action, but it does not support it",
  InternalError: "the charge point failed while it handled the message",
  ProtocolError: "the format of the message is not the one of the protocol",
  FormationViolation: "the payload of the message does not follow the schema",
  PropertyConstraintViolation: "a field of the payload breaks a rule of the schema",
  OccurrenceConstraintViolation: "a field of the payload appears too many times",
  TypeConstraintViolation: "a field of the payload has the wrong type",
  GenericError: "the charge point failed for a reason that the protocol does not name",
  SecurityError: "the charge point refused the message for a reason of security"
};

/** The reasons that a charge point sends with the end of a transaction. */
const TRANSACTION_REASONS: Record<string, string> = {
  EmergencyStop: "the driver pressed the emergency stop",
  EVDisconnected: "the vehicle was unplugged",
  HardReset: "the charge point was reset",
  Local: "the transaction ended on the charge point",
  Other: "the transaction ended for a reason that the protocol does not name",
  PowerLoss: "the charge point lost the power",
  Reboot: "the charge point was restarted",
  Remote: "the management system ended the transaction",
  SoftReset: "the charge point was reset without losing the power",
  UnlockCommand: "the management system asked to unlock the connector"
};

/** The states of the connector of a charge point, in 1.6J. */
const STATUS_16: Record<string, string> = {
  Available: "the connector is free",
  Preparing: "the connector is preparing the vehicle",
  Charging: "the connector is charging",
  SuspendedEVSE: "the charge point suspended the charge",
  SuspendedEV: "the vehicle suspended the charge",
  Finishing: "the charge is ending",
  Reserved: "the connector is reserved",
  Unavailable: "the connector is not working",
  Faulted: "the connector has a fault"
};

/** The phases of a measure, in 1.6J. */
const PHASES_16: Record<string, string> = {
  L1: "the first phase",
  L2: "the second phase",
  L3: "the third phase",
  N: "the neutral",
  "L1-N": "the first phase and the neutral",
  "L2-N": "the second phase and the neutral",
  "L3-N": "the third phase and the neutral",
  "L1-L2": "the first and the second phase",
  "L2-L3": "the second and the third phase",
  "L3-L1": "the third and the first phase",
  "L1-N-L2": "the first phase, the neutral, and the second phase",
  "L2-N-L3": "the second phase, the neutral, and the third phase",
  "L3-N-L1": "the third phase, the neutral, and the first phase"
};

/** A decoded message of the protocol. */
interface OcppMessage {
  messageTypeId: number;
  kind: "call" | "callResult" | "callError";
  uniqueId: string;
  action?: string;
  payload: Record<string, unknown>;
  error?: { code: string; description: string; details?: unknown };
  raw: string;
}

/** Reads the bytes of a payload, whether it is hexadecimal or Base64. */
function decodeBinary(raw: string): Uint8Array | undefined {
  const compact = raw.replace(/\s+/gu, "");
  if (/^(?:[0-9a-f]{2})+$/iu.test(compact)) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  if (!/^[A-Za-z0-9+/=_-]+$/u.test(compact)) return undefined;
  const normalized = compact.replace(/-/gu, "+").replace(/_/gu, "/");
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return undefined;
  }
}

/** Reads the text of the bytes. */
function textOf(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return text;
}

/** Decodes one frame of the protocol, or the JSON of a message. */
export function decodeOcppMessage(raw: string): OcppMessage {
  const trimmed = raw.trim();
  if (!trimmed) throw new InspectionError("Paste a frame or a message of the protocol.");
  let json = trimmed;
  if (!trimmed.startsWith("[")) {
    const bytes = decodeBinary(trimmed);
    if (!bytes) throw new InspectionError("The payload is neither hexadecimal, nor Base64, nor the JSON of a message.");
    if (bytes.length < 4) throw new InspectionError("The frame is too short to hold a message.");
    const length = (bytes[0] ?? 0) * 256 + (bytes[1] ?? 0);
    if (length + 2 !== bytes.length) {
      throw new InspectionError(
        `The frame declares a length of ${length} bytes, but it holds ${bytes.length - 2}.`
      );
    }
    json = textOf(bytes.slice(2));
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new InspectionError("The frame does not hold JSON that can be read.");
  }
  if (!Array.isArray(parsed) || parsed.length < 3) {
    throw new InspectionError("A message of the protocol is an array that begins with its type and its number.");
  }
  const messageTypeId = Number(parsed[0]);
  const uniqueId = String(parsed[1] ?? "");
  if (messageTypeId === 2) {
    return {
      messageTypeId,
      kind: "call",
      uniqueId,
      action: String(parsed[2] ?? ""),
      payload: (parsed[3] ?? {}) as Record<string, unknown>,
      raw: json
    };
  }
  if (messageTypeId === 3) {
    return {
      messageTypeId,
      kind: "callResult",
      uniqueId,
      payload: (parsed[2] ?? {}) as Record<string, unknown>,
      raw: json
    };
  }
  if (messageTypeId === 4) {
    return {
      messageTypeId,
      kind: "callError",
      uniqueId,
      payload: {},
      error: {
        code: String(parsed[2] ?? ""),
        description: String(parsed[3] ?? ""),
        details: parsed[4]
      },
      raw: json
    };
  }
  throw new InspectionError(`The type of the message ${messageTypeId} is not one of the protocol.`);
}

/** The library of the protocol, loaded for the version that is asked of. */
async function library(version: OcppVersion): Promise<{
  validate: (message: unknown) => boolean;
  schemas: Record<string, Record<string, unknown>>;
}> {
  const module = await import("typed-ocpp");
  if (version === "1.6") {
    return {
      validate: module.OCPP16.validate as (message: unknown) => boolean,
      schemas: module.OCPP16.schemas as unknown as Record<string, Record<string, unknown>>
    };
  }
  return {
    validate: module.OCPP20.validate as (message: unknown) => boolean,
    schemas: module.OCPP20.schemas as unknown as Record<string, Record<string, unknown>>
  };
}

/** The errors of the last validation of the reference implementation. */
function errorsOf(validate: (message: unknown) => boolean): string[] {
  return [...((validate as unknown as { errors?: string[] }).errors ?? [])];
}

/** The fields that the schema of a message allows, and those that it demands. */
function schemaOf(schemas: Record<string, Record<string, unknown>>, message: OcppMessage, action?: string) {
  const name = message.kind === "call" ? `${action}Request` : `${action}Response`;
  if (!action) return undefined;
  return schemas[name];
}

/** The name of the direction of a message. */
function directionOf(message: OcppMessage, version: OcppVersion): string {
  if (message.kind !== "call" || !message.action) return "an answer";
  const fromManagement =
    version === "1.6" ? CSMS_TO_CHARGE_POINT_16.has(message.action) : CSMS_TO_CHARGE_POINT_20.has(message.action);
  return fromManagement ? "the management system to the charge point" : "the charge point to the management system";
}

/** Reads the measures of a message, and decodes the values of 1.6J. */
function readMeasures(message: OcppMessage, version: OcppVersion): Array<Record<string, unknown>> {
  const measures: Array<Record<string, unknown>> = [];
  if (version === "1.6") {
    const list = [
      ...((message.payload.meterValue as Array<Record<string, unknown>> | undefined) ?? []),
      ...((message.payload.transactionData as Array<Record<string, unknown>> | undefined) ?? [])
    ];
    for (const meterValue of list) {
      const samples = (meterValue.sampledValue as Array<Record<string, unknown>> | undefined) ?? [];
      for (const sample of samples) {
        const raw = sample.value;
        const multiplier = typeof sample.multiplier === "number" ? sample.multiplier : 1;
        const value = typeof raw === "string" ? Number.parseFloat(raw) : undefined;
        measures.push({
          context: sample.context ?? "",
          measurand: sample.measurand ?? "Energy.Active.Import.Register",
          phase: sample.phase ?? "",
          unit: sample.unit ?? "Wh",
          raw: raw ?? "",
          multiplier,
          value: value === undefined || Number.isNaN(value) ? undefined : value * multiplier,
          location: sample.location ?? ""
        });
      }
    }
    return measures;
  }
  const list = (message.payload.meterValue as Array<Record<string, unknown>> | undefined) ?? [];
  for (const meterValue of list) {
    const samples = (meterValue.sampledValue as Array<Record<string, unknown>> | undefined) ?? [];
    for (const sample of samples) {
      const unit = (sample.unitOfMeasure as Record<string, unknown> | undefined) ?? {};
      const multiplier = typeof unit.multiplier === "number" ? unit.multiplier : 1;
      const raw = sample.value;
      const value = typeof raw === "number" ? raw : typeof raw === "string" ? Number.parseFloat(raw) : undefined;
      const measurand = sample.measurand as Record<string, unknown> | undefined;
      const phase = sample.phase as Record<string, unknown> | undefined;
      const location = sample.location as Record<string, unknown> | undefined;
      measures.push({
        context: sample.context ?? "",
        measurand: measurand?.value ?? "",
        phase: phase?.value ?? "",
        unit: unit.unitCode ?? "",
        raw: raw ?? "",
        multiplier,
        value: value === undefined || Number.isNaN(value) ? undefined : value * multiplier,
        location: location?.value ?? ""
      });
    }
  }
  return measures;
}

/** Checks one message, and explains what it holds. */
async function inspectMessage(
  message: OcppMessage,
  version: OcppVersion,
  lib: Awaited<ReturnType<typeof library>>,
  findings: Finding[],
  actions: Map<string, string>
): Promise<Record<string, unknown>> {
  if (message.kind === "call" && message.action) actions.set(message.uniqueId, message.action);
  const action = message.action ?? actions.get(message.uniqueId);
  const data: Record<string, unknown> = {
    kind: message.kind,
    uniqueId: message.uniqueId,
    action: action ?? "",
    direction: directionOf(message, version),
    payload: message.payload
  };

  if (message.kind === "callError") {
    const code = message.error?.code ?? "";
    const meaning = CALL_ERRORS[code];
    findings.push(
      finding(
        "error",
        `The message carries the error ${code}`,
        meaning
          ? `The error means that ${meaning}. The description of the message says: ${message.error?.description ?? "nothing"}.`
          : `The error is not one of the protocol. The description of the message says: ${message.error?.description ?? "nothing"}.`
      )
    );
    data.error = message.error;
    return data;
  }

  const schema = schemaOf(lib.schemas, message, action);
  if (!schema) {
    findings.push(
      finding(
        action ? "warning" : "info",
        action ? `The action ${action} is not one of the protocol` : "The message is an answer",
        action
          ? "The protocol of this version does not know that action, so its payload cannot be checked."
          : "The answer of the management system carries the result of an action of the charge point."
      )
    );
    return data;
  }

  const valid = lib.validate(
    message.kind === "call"
      ? [message.messageTypeId, message.uniqueId, action, message.payload]
      : [message.messageTypeId, message.uniqueId, message.payload]
  );
  const properties = (schema.properties ?? {}) as Record<string, unknown>;
  const required = (schema.required ?? []) as string[];
  const unknown = Object.keys(message.payload).filter((key) => !(key in properties));

  if (valid) {
    findings.push(
      finding(
        "ok",
        `The ${message.kind === "call" ? "payload" : "answer"} of ${action} follows the schema of the version ${version}`,
        `The schema demands ${required.length} field(s) and allows ${Object.keys(properties).length}.`
      )
    );
  } else {
    findings.push(
      finding(
        "error",
        `The ${message.kind === "call" ? "payload" : "answer"} of ${action} does not follow the schema of the version ${version}`,
        errorsOf(lib.validate).join(" ")
      )
    );
  }
  if (unknown.length) {
    findings.push(
      finding(
        "warning",
        "The payload carries fields that the schema does not know",
        `The fields ${unknown.join(", ")} are not part of the message ${action} of the version ${version}. A management system that refuses the unknown fields rejects the message.`
      )
    );
  }

  // The fields that the protocol of this version demands, and that are there.
  const missing = required.filter((key) => !(key in message.payload));
  data.required = required;
  data.missing = missing;

  // The measures, with the values that a charge point sends.
  const measures = readMeasures(message, version);
  if (measures.length) {
    data.measures = measures;
    for (const measure of measures) {
      if (version === "1.6" && typeof measure.raw === "string" && measure.raw !== "") {
        const multiplier = Number(measure.multiplier);
        if (multiplier !== 1) {
          findings.push(
            finding(
              "info",
              `The value ${measure.raw} of the measure is multiplied by ${multiplier}`,
              `The protocol of 1.6J sends the value of a measure as a text with a multiplier: ${measure.raw} × ${multiplier} = ${measure.value}. A system that reads the text as it is is wrong by a factor of ${multiplier}.`
            )
          );
        }
      }
      if (measure.phase && PHASES_16[String(measure.phase)]) {
        findings.push(
          finding(
            "info",
            `The measure is of the phase ${measure.phase}`,
            `That phase is ${PHASES_16[String(measure.phase)]}.`
          )
        );
      }
    }
  }

  // The status of the connector.
  if (message.action === "StatusNotification" && version === "1.6") {
    const status = String(message.payload.status ?? "");
    data.status = status;
    if (STATUS_16[status]) {
      findings.push(finding("info", `The connector is ${status}`, `That status means that ${STATUS_16[status]}.`));
    }
  }

  // The reason of the end of a transaction.
  if (message.action === "StopTransaction") {
    const reason = String(message.payload.reason ?? "");
    data.reason = reason;
    if (reason && TRANSACTION_REASONS[reason]) {
      findings.push(
        finding("info", `The transaction ended with the reason ${reason}`, `That reason means that ${TRANSACTION_REASONS[reason]}.`)
      );
    }
  }

  return data;
}

/** Checks the order of the messages of a session. */
function inspectSession(messages: OcppMessage[], version: OcppVersion, findings: Finding[]): Record<string, unknown> {
  const calls = new Map<string, OcppMessage>();
  const results = new Map<string, OcppMessage>();
  const timeline: Array<Record<string, unknown>> = [];
  let booted = false;
  let authorised = false;
  let started = false;
  let stopped = false;
  const transactionIds = new Set<number>();

  for (const message of messages) {
    const action = message.action ?? (message.kind === "callError" ? "an error" : "an answer");
    timeline.push({
      kind: message.kind,
      action,
      uniqueId: message.uniqueId,
      direction: directionOf(message, version)
    });

    if (message.kind === "call") {
      if (calls.has(message.uniqueId)) {
        findings.push(
          finding(
            "error",
            `The number ${message.uniqueId} is used twice`,
            "The protocol asks every request to carry a number that no other request of the session carries."
          )
        );
      }
      calls.set(message.uniqueId, message);
      if (message.action === "BootNotification") booted = true;
      if (message.action === "Authorize") authorised = true;
      if (message.action === "StartTransaction") {
        started = true;
        const transactionId = message.payload.transactionId;
        if (typeof transactionId === "number") transactionIds.add(transactionId);
      }
      if (message.action === "StopTransaction") {
        stopped = true;
        const transactionId = message.payload.transactionId;
        if (typeof transactionId === "number") transactionIds.add(transactionId);
      }
      if ((message.action === "Authorize" || message.action === "StartTransaction") && !booted) {
        findings.push(
          finding(
            "warning",
            `The message ${message.action} comes before the notification of the arrival`,
            "The protocol expects the charge point to announce itself with a BootNotification before it asks for anything."
          )
        );
      }
      if (message.action === "StopTransaction" && !started) {
        findings.push(
          finding(
            "error",
            "A transaction ends without having begun",
            "No StartTransaction comes before the StopTransaction, so the management system has nothing to close."
          )
        );
      }
    } else {
      if (results.has(message.uniqueId)) {
        findings.push(
          finding(
            "error",
            `The answer ${message.uniqueId} comes twice`,
            "The protocol asks every request to receive one answer, and only one."
          )
        );
      }
      results.set(message.uniqueId, message);
      if (!calls.has(message.uniqueId)) {
        findings.push(
          finding(
            "warning",
            `The answer ${message.uniqueId} answers nothing`,
            "No request of the session carries that number."
          )
        );
      }
    }
  }

  for (const uniqueId of calls.keys()) {
    if (!results.has(uniqueId)) {
      findings.push(
        finding(
          "warning",
          `The request ${uniqueId} never gets an answer`,
          "The session ends before the management system answers that request."
        )
      );
    }
  }
  if (started && !stopped) {
    findings.push(
      finding(
        "info",
        "The session ends with a transaction open",
        "A StopTransaction closes a transaction. Without it, the management system keeps the transaction open."
      )
    );
  }
  if (authorised && !started) {
    findings.push(
      finding(
        "info",
        "The session authorises a card but starts no transaction",
        "An Authorize alone is normal when the driver plugs in and takes the card out before the charge starts."
      )
    );
  }
  if (booted && started) {
    findings.push(
      finding(
        "ok",
        "The session follows the order of the protocol",
        `${messages.length} message(s), ${calls.size} request(s), and ${results.size} answer(s).`
      )
    );
  }
  return { timeline, transactions: [...transactionIds] };
}

/** Reads the messages of the protocol. */
export async function inspectOcpp(input: OcppInput): Promise<InspectionResult> {
  const raw = (input.payload ?? "").trim();
  if (!raw) throw new InspectionError("Paste a frame of the protocol, or one frame per line.");
  const version: OcppVersion = input.version === "2.0.1" ? "2.0.1" : "1.6";
  const findings: Finding[] = [];
  const lib = await library(version);

  const lines = raw
    .split(/\r?\n/gu)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const messages: OcppMessage[] = [];
  for (const line of lines) {
    try {
      messages.push(decodeOcppMessage(line));
    } catch (error) {
      if (messages.length === 0) throw error;
      findings.push(
        finding(
          "error",
          "A line of the session is not a message of the protocol",
          error instanceof InspectionError ? error.message : String(error)
        )
      );
    }
  }
  if (!messages.length) throw new InspectionError("No message of the protocol was found.");

  const data: Record<string, unknown> = { version, messages: [] };
  const described: Array<Record<string, unknown>> = [];
  const actions = new Map<string, string>();
  for (const message of messages) {
    described.push(await inspectMessage(message, version, lib, findings, actions));
  }
  data.messages = described;

  if (input.mode === "session") {
    Object.assign(data, inspectSession(messages, version, findings));
  }

  const summary = {
    version,
    messages: messages.length,
    actions: [...new Set(messages.map((message) => message.action).filter(Boolean))].join(", ") || "none",
    errors: messages.filter((message) => message.kind === "callError").length,
    valid: messages.filter((message) => message.kind === "call").length
  };

  return { summary, findings, data };
}
