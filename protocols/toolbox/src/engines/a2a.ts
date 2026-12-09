/**
 * Inspector for the Agent2Agent (A2A) protocol.
 *
 * The engine validates an Agent Card against the v1.0 data model, verifies the
 * JSON Web Signature of the card with the JCS canonicalization of the
 * specification, and replays a trace of task states through the state machine
 * of the protocol.
 */

import { canonicalizeAgentCard, taskStateFromJSON, taskStateToJSON } from "@a2a-js/sdk";
import * as jose from "jose";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const MAX_INPUT = 512 * 1024;

export interface A2AInput {
  /** The mode of the inspection. */
  mode: "auto" | "card" | "lifecycle";
  /** The Agent Card or the trace, as JSON. */
  data: string;
  /** The public key of the Agent Card signature, as a JWK or a JWKS. */
  key?: string;
}

/** The states of the A2A task lifecycle. */
const TASK_STATES: Record<string, string> = {
  TASK_STATE_UNSPECIFIED: "The task is in an unknown or indeterminate state",
  TASK_STATE_SUBMITTED: "The task has been submitted and acknowledged",
  TASK_STATE_WORKING: "The task is actively being processed by the agent",
  TASK_STATE_COMPLETED: "The task has finished successfully",
  TASK_STATE_FAILED: "The task has finished with an error",
  TASK_STATE_CANCELED: "The task has been canceled before completion",
  TASK_STATE_INPUT_REQUIRED: "The agent requires additional user input",
  TASK_STATE_REJECTED: "The agent has decided to not perform the task",
  TASK_STATE_AUTH_REQUIRED: "Authentication is required to proceed"
};

/** The states that end the lifecycle of a task. */
const TERMINAL_STATES = new Set([
  "TASK_STATE_COMPLETED",
  "TASK_STATE_FAILED",
  "TASK_STATE_CANCELED",
  "TASK_STATE_REJECTED"
]);

/** The states that interrupt the processing and wait for the client. */
const INTERRUPTED_STATES = new Set(["TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED"]);

/**
 * The transitions that the protocol allows. A task moves from the submitted
 * state into the working state, may ask the client for input or for a
 * credential, and ends in one of the terminal states.
 */
const ALLOWED_TRANSITIONS: Record<string, Set<string>> = {
  TASK_STATE_UNSPECIFIED: new Set(Object.keys(TASK_STATES)),
  TASK_STATE_SUBMITTED: new Set([
    "TASK_STATE_WORKING",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_AUTH_REQUIRED"
  ]),
  TASK_STATE_WORKING: new Set([
    "TASK_STATE_WORKING",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_AUTH_REQUIRED"
  ]),
  TASK_STATE_INPUT_REQUIRED: new Set([
    "TASK_STATE_WORKING",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED"
  ]),
  TASK_STATE_AUTH_REQUIRED: new Set([
    "TASK_STATE_WORKING",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED"
  ]),
  TASK_STATE_COMPLETED: new Set(),
  TASK_STATE_FAILED: new Set(),
  TASK_STATE_CANCELED: new Set(),
  TASK_STATE_REJECTED: new Set()
};

/** The error codes of the protocol with their meaning. */
const ERROR_CODES: Record<string, string> = {
  "-32001": "TaskNotFoundError",
  "-32002": "TaskNotCancelableError",
  "-32003": "PushNotificationNotSupportedError",
  "-32004": "UnsupportedOperationError",
  "-32005": "ContentTypeNotSupportedError",
  "-32006": "InvalidAgentResponseError",
  "-32007": "ExtendedAgentCardNotConfiguredError",
  "-32008": "ExtensionSupportRequiredError",
  "-32009": "VersionNotSupportedError"
};

/** The fields that the Agent Card of the v1.0 data model requires. */
const REQUIRED_CARD_FIELDS = [
  "name",
  "description",
  "supportedInterfaces",
  "version",
  "capabilities",
  "defaultInputModes",
  "defaultOutputModes",
  "skills"
] as const;

/** The fields that a skill of the Agent Card requires. */
const REQUIRED_SKILL_FIELDS = ["id", "name", "description", "tags"] as const;

/** The fields that an interface of the Agent Card requires. */
const REQUIRED_INTERFACE_FIELDS = ["url", "protocolBinding", "protocolVersion"] as const;

/** The protocol bindings that the specification defines. */
const KNOWN_BINDINGS = new Set(["JSONRPC", "GRPC", "HTTP+JSON"]);

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function parseJson(value: string, label: string): unknown {
  const trimmed = value.trim();
  if (!trimmed) throw new InspectionError(`Paste the ${label} as JSON.`);
  try {
    return JSON.parse(trimmed);
  } catch (cause) {
    throw new InspectionError(
      `The ${label} is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
}

/** The state of a task, normalized to the name of the enumeration. */
function normalizeState(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const upper = value.toUpperCase();
  if (upper.startsWith("TASK_STATE_")) return upper;
  // The short names of the protocol are accepted as well.
  const short = `TASK_STATE_${upper.replace(/^TASK_STATE_/u, "")}`;
  return short in TASK_STATES ? short : undefined;
}

/** Collects the task states of a trace of JSON-RPC responses and SSE events. */
function collectStates(value: unknown, states: string[], depth = 0): void {
  if (depth > 12) return;
  const record = asRecord(value);
  if (!record) return;
  const status = asRecord(record.status);
  if (status && typeof status.state === "string") {
    const state = normalizeState(status.state);
    if (state) states.push(state);
  }
  if (record.task !== undefined) collectStates(record.task, states, depth + 1);
  if (record.statusUpdate !== undefined) collectStates(record.statusUpdate, states, depth + 1);
  if (record.result !== undefined) collectStates(record.result, states, depth + 1);
  if (record.tasks !== undefined && Array.isArray(record.tasks)) {
    for (const task of record.tasks) collectStates(task, states, depth + 1);
  }
}

/** Reads the trace of the task states from the input. */
function readTrace(value: unknown): string[] {
  if (Array.isArray(value)) {
    const states: string[] = [];
    for (const entry of value) {
      if (typeof entry === "string") {
        const state = normalizeState(entry);
        if (state) states.push(state);
        continue;
      }
      collectStates(entry, states);
    }
    return states;
  }
  const record = asRecord(value);
  if (!record) return [];
  if (Array.isArray(record.events)) {
    const states: string[] = [];
    for (const entry of record.events) collectStates(entry, states);
    return states;
  }
  const states: string[] = [];
  collectStates(record, states);
  return states;
}

/** Checks the Agent Card against the data model of the v1.0 specification. */
function checkAgentCard(card: Record<string, unknown>, findings: Finding[]): void {
  for (const field of REQUIRED_CARD_FIELDS) {
    const value = card[field];
    if (value === undefined || value === null) {
      findings.push(finding("error", `The card misses the field ${field}`, `The field ${field} is required by the data model of the protocol.`, "a2a.card"));
    } else if (typeof value === "string" && value.trim() === "") {
      findings.push(finding("error", `The field ${field} is empty`, `The field ${field} is required and must not be empty.`, "a2a.card"));
    } else if (Array.isArray(value) && value.length === 0) {
      findings.push(finding("error", `The field ${field} is empty`, `The field ${field} is required and must hold at least one entry.`, "a2a.card"));
    }
  }

  const interfaces = Array.isArray(card.supportedInterfaces) ? card.supportedInterfaces : [];
  interfaces.forEach((entry, index) => {
    const record = asRecord(entry);
    if (!record) {
      findings.push(finding("error", `The interface ${index} is not an object`, "Every entry of supportedInterfaces must be an object.", "a2a.card"));
      return;
    }
    for (const field of REQUIRED_INTERFACE_FIELDS) {
      if (typeof record[field] !== "string" || (record[field] as string).trim() === "") {
        findings.push(
          finding(
            "error",
            `The interface ${index} misses the field ${field}`,
            `Every entry of supportedInterfaces requires the field ${field}.`,
            `a2a.card.supportedInterfaces[${index}]`
          )
        );
      }
    }
    const binding = record.protocolBinding;
    if (typeof binding === "string" && !KNOWN_BINDINGS.has(binding)) {
      findings.push(
        finding(
          "info",
          `The interface ${index} declares the binding ${binding}`,
          "The specification defines the bindings JSONRPC, GRPC, and HTTP+JSON. Other bindings are an open form for extensions.",
          `a2a.card.supportedInterfaces[${index}].protocolBinding`
        )
      );
    }
    const url = record.url;
    if (typeof url === "string" && url.trim() !== "") {
      const isGrpc = record.protocolBinding === "GRPC";
      // The specification describes the address of a gRPC interface as
      // hostname:port, while the sample card of section 8.5 uses an absolute
      // URL. Both forms are accepted.
      const grpcHost = /^[^/\s:]+:\d+$/u.test(url.trim());
      let parsed: URL | undefined;
      try {
        parsed = new URL(url);
      } catch {
        parsed = undefined;
      }
      if (isGrpc) {
        if (!grpcHost && !parsed) {
          findings.push(
            finding(
              "warning",
              `The interface ${index} does not use a gRPC address`,
              "The address of a gRPC interface should be in the format hostname:port or an absolute URL.",
              `a2a.card.supportedInterfaces[${index}].url`
            )
          );
        }
      } else if (!parsed) {
        findings.push(
          finding(
            "error",
            `The URL of the interface ${index} is not valid`,
            "The URL of an interface must be an absolute URL.",
            `a2a.card.supportedInterfaces[${index}].url`
          )
        );
      } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        findings.push(
          finding(
            "warning",
            `The URL of the interface ${index} uses ${parsed.protocol}`,
            "The production deployments of the protocol use HTTPS for the HTTP based bindings.",
            `a2a.card.supportedInterfaces[${index}].url`
          )
        );
      }
    }
  });

  const skills = Array.isArray(card.skills) ? card.skills : [];
  const seen = new Set<string>();
  skills.forEach((entry, index) => {
    const record = asRecord(entry);
    if (!record) {
      findings.push(finding("error", `The skill ${index} is not an object`, "Every entry of skills must be an object.", "a2a.card"));
      return;
    }
    for (const field of REQUIRED_SKILL_FIELDS) {
      const value = record[field];
      const empty = value === undefined || value === null || (typeof value === "string" && value.trim() === "") || (Array.isArray(value) && value.length === 0);
      if (empty) {
        findings.push(
          finding(
            "error",
            `The skill ${index} misses the field ${field}`,
            `Every skill of the card requires the field ${field}.`,
            `a2a.card.skills[${index}].${field}`
          )
        );
      }
    }
    if (typeof record.id === "string") {
      if (seen.has(record.id)) {
        findings.push(
          finding(
            "error",
            `The skill ${record.id} is used twice`,
            "The identifier of a skill must be unique within the card.",
            `a2a.card.skills[${index}].id`
          )
        );
      }
      seen.add(record.id);
    }
  });

  // The security requirements must refer to a scheme of the card.
  const schemes = asRecord(card.securitySchemes) ?? {};
  const requirements = Array.isArray(card.securityRequirements) ? card.securityRequirements : [];
  requirements.forEach((entry, index) => {
    const record = asRecord(entry);
    const list = asRecord(record?.schemes);
    if (!list) return;
    for (const name of Object.keys(list)) {
      if (!(name in schemes)) {
        findings.push(
          finding(
            "error",
            `The security requirement ${index} uses the unknown scheme ${name}`,
            `The card declares no security scheme with the name ${name}.`,
            `a2a.card.securityRequirements[${index}].schemes.${name}`
          )
        );
      }
    }
  });
}

/** Verifies the JSON Web Signature of the Agent Card. */
async function verifySignature(card: Record<string, unknown>, keyText: string, findings: Finding[]): Promise<void> {
  const signatures = Array.isArray(card.signatures) ? card.signatures : [];
  if (signatures.length === 0) {
    findings.push(
      finding(
        "info",
        "The card carries no signature",
        "The signatures of an Agent Card are optional. A client that trusts the card should verify at least one signature.",
        "a2a.card"
      )
    );
    return;
  }
  let key: jose.CryptoKey | jose.JWK;
  try {
    const parsed = JSON.parse(keyText) as jose.JWK | { keys?: jose.JWK[] };
    if ("keys" in parsed && Array.isArray(parsed.keys)) {
      if (parsed.keys.length === 0) throw new Error("The key set holds no key.");
      key = parsed.keys[0];
    } else {
      key = parsed as jose.JWK;
    }
  } catch (cause) {
    throw new InspectionError(
      `The public key is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }

  // The payload of the signature is the canonical form of the card without
  // the signatures, as the specification of section 8.4.1 requires.
  let canonical: string;
  try {
    canonical = canonicalizeAgentCard(card as never);
  } catch (cause) {
    throw new InspectionError(
      `The card could not be canonicalized: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
  const payload = jose.base64url.encode(new TextEncoder().encode(canonical));

  let verified = 0;
  for (const [index, entry] of signatures.entries()) {
    const record = asRecord(entry);
    const protectedHeader = typeof record?.protected === "string" ? record.protected : undefined;
    const signature = typeof record?.signature === "string" ? record.signature : undefined;
    if (!protectedHeader || !signature) {
      findings.push(
        finding(
          "error",
          `The signature ${index} is incomplete`,
          "A signature of the card requires the fields protected and signature.",
          `a2a.card.signatures[${index}]`
        )
      );
      continue;
    }
    let header: jose.JWSHeaderParameters;
    try {
      // The protected field of the card holds the base64url encoded header
      // alone, so it is read through the JSON serialization of the JWS.
      header = jose.decodeProtectedHeader({ protected: protectedHeader });
    } catch {
      findings.push(
        finding(
          "error",
          `The protected header of the signature ${index} is not valid`,
          "The protected header of a signature is a base64url encoded JSON object.",
          `a2a.card.signatures[${index}].protected`
        )
      );
      continue;
    }
    for (const parameter of ["alg", "typ", "kid"] as const) {
      if (!header[parameter]) {
        findings.push(
          finding(
            "warning",
            `The protected header of the signature ${index} misses ${parameter}`,
            "The protected header of a signature must include the parameters alg, typ, and kid.",
            `a2a.card.signatures[${index}].protected`
          )
        );
      }
    }
    try {
      const unprotected = asRecord(record?.header) as jose.JWSHeaderParameters | undefined;
      await jose.flattenedVerify(
        { payload, protected: protectedHeader, signature, ...(unprotected ? { header: unprotected } : {}) },
        key
      );
      verified += 1;
      findings.push(
        finding(
          "ok",
          `The signature ${index} is valid`,
          `The signature with the key ${header.kid ?? "without a key identifier"} verifies against the canonical form of the card.`,
          `a2a.card.signatures[${index}]`
        )
      );
    } catch (cause) {
      findings.push(
        finding(
          "error",
          `The signature ${index} is not valid`,
          `The verification failed: ${cause instanceof Error ? cause.message : "unknown error"}`,
          `a2a.card.signatures[${index}]`
        )
      );
    }
  }
  if (verified === 0) {
    findings.push(
      finding(
        "error",
        "No signature of the card verifies",
        "A client that trusts the card should not accept a card without a valid signature.",
        "a2a.card"
      )
    );
  }
}

/** Replays the states of a trace through the state machine of the protocol. */
function replayStates(states: string[], findings: Finding[]): Array<Record<string, unknown>> {
  const timeline: Array<Record<string, unknown>> = [];
  let previous: string | undefined;
  states.forEach((state, index) => {
    const allowed = previous ? ALLOWED_TRANSITIONS[previous] : undefined;
    const legal = previous === undefined ? true : allowed?.has(state) ?? false;
    timeline.push({
      index,
      state,
      description: TASK_STATES[state],
      from: previous ?? null,
      legal
    });
    if (!legal && previous) {
      const terminal = TERMINAL_STATES.has(previous);
      findings.push(
        finding(
          "error",
          `The transition from ${previous} to ${state} is not allowed`,
          terminal
            ? `The state ${previous} is a terminal state. A task in a terminal state cannot accept further messages.`
            : `The specification does not allow the transition from ${previous} to ${state}.`,
          `a2a.trace[${index}]`
        )
      );
    }
    previous = state;
  });
  if (states.length > 0) {
    const last = states[states.length - 1];
    if (TERMINAL_STATES.has(last)) {
      findings.push(
        finding(
          "ok",
          `The task ends in the terminal state ${last}`,
          TASK_STATES[last],
          "a2a.trace"
        )
      );
    } else if (INTERRUPTED_STATES.has(last)) {
      findings.push(
        finding(
          "info",
          `The task waits in the interrupted state ${last}`,
          "The client has to act before the agent continues the processing.",
          "a2a.trace"
        )
      );
    } else {
      findings.push(
        finding(
          "info",
          `The task is still in the state ${last}`,
          "The task has not reached a terminal state, so the client keeps polling, streaming, or waits for a push notification.",
          "a2a.trace"
        )
      );
    }
  }
  return timeline;
}

export async function inspectA2A(input: A2AInput): Promise<InspectionResult> {
  const raw = (input.data ?? "").trim();
  if (!raw) throw new InspectionError("Paste an Agent Card or a trace of task states as JSON.");
  if (raw.length > MAX_INPUT) throw new InspectionError("The input is larger than the 512 KiB safety limit.");
  const parsed = parseJson(raw, input.mode === "lifecycle" ? "trace" : "Agent Card");

  const findings: Finding[] = [];
  const summary: Record<string, unknown> = {};

  const record = asRecord(parsed);
  const looksLikeCard = Boolean(
    record &&
      (typeof record.name === "string" ||
        typeof record.supportedInterfaces === "function" ||
        Array.isArray(record.supportedInterfaces) ||
        Array.isArray(record.skills))
  );

  const mode = input.mode === "auto" ? (looksLikeCard ? "card" : "lifecycle") : input.mode;

  if (mode === "card") {
    if (!record) throw new InspectionError("The Agent Card must be a JSON object.");
    checkAgentCard(record, findings);

    const skills = Array.isArray(record.skills) ? record.skills : [];
    const interfaces = Array.isArray(record.supportedInterfaces) ? record.supportedInterfaces : [];
    summary.agent = typeof record.name === "string" ? record.name : undefined;
    summary.version = typeof record.version === "string" ? record.version : undefined;
    summary.skills = skills.length;
    summary.interfaces = interfaces.length;
    summary.bindings = interfaces.map((entry) => asRecord(entry)?.protocolBinding).filter(Boolean);
    summary.capabilities = asRecord(record.capabilities);
    summary.discoveryPath = "/.well-known/agent-card.json";

    const keyText = (input.key ?? "").trim();
    if (keyText) {
      await verifySignature(record, keyText, findings);
    } else if (Array.isArray(record.signatures) && record.signatures.length > 0) {
      findings.push(
        finding(
          "info",
          "The signature of the card was not checked",
          "Paste the public key of the agent as a JWK to verify the signature of the card.",
          "a2a.card"
        )
      );
    }

    const errors = findings.filter((item) => item.severity === "error").length;
    summary.errors = errors;
    summary.valid = errors === 0;
  } else {
    const states = readTrace(parsed);
    if (states.length === 0) {
      throw new InspectionError("The trace holds no task state. Paste a task, a status update, or a list of the states of the task.");
    }
    const timeline = replayStates(states, findings);
    summary.states = states.length;
    summary.finalState = states[states.length - 1];
    summary.terminal = TERMINAL_STATES.has(states[states.length - 1]);
    summary.errors = findings.filter((item) => item.severity === "error").length;
    summary.timeline = timeline;
  }

  return {
    summary,
    findings,
    data: { mode, parsed }
  };
}

/** The error codes of the protocol with their meaning. */
export function describeErrorCode(code: number | string): string | undefined {
  return ERROR_CODES[String(code)];
}

/** The name of a state of the task lifecycle. */
export function describeTaskState(state: string): string | undefined {
  const normalized = normalizeState(state);
  return normalized ? TASK_STATES[normalized] : undefined;
}

/** The numeric value of a state of the task lifecycle, as the protocol uses it. */
export function taskStateNumber(state: string): number | undefined {
  const normalized = normalizeState(state);
  if (!normalized) return undefined;
  const value = taskStateFromJSON(normalized);
  return taskStateToJSON(value) === normalized ? value : undefined;
}
