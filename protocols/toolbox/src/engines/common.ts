export type Severity = "error" | "warning" | "info" | "ok";

export interface Finding {
  severity: Severity;
  title: string;
  detail: string;
  path?: string;
}

export interface InspectionResult {
  summary: Record<string, unknown>;
  findings: Finding[];
  data?: unknown;
}

export class InspectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InspectionError";
  }
}

export function finding(
  severity: Severity,
  title: string,
  detail: string,
  path?: string
): Finding {
  return { severity, title, detail, ...(path ? { path } : {}) };
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export function parseJsonObject(value: string, label = "JSON"): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch (cause) {
    throw new InspectionError(
      `${label} is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
  const record = asRecord(parsed);
  if (!record) throw new InspectionError(`${label} must be a JSON object.`);
  return record;
}

export function errorMessage(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const value of bytes) binary += String.fromCharCode(value);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function stableJson(value: unknown): string {
  return JSON.stringify(value, (_key, item) => {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      return Object.fromEntries(Object.entries(item as Record<string, unknown>).sort(([left], [right]) => left.localeCompare(right)));
    }
    return item;
  }, 2);
}
