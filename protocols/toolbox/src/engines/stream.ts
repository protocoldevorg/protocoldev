import { createParser, type EventSourceMessage } from "eventsource-parser";
import { InspectionError, asRecord, errorMessage, finding, type Finding, type InspectionResult } from "./common";

interface Frame {
  index: number;
  kind: "sse" | "ndjson";
  event?: string;
  id?: string;
  data: string;
  json?: unknown;
  validJson: boolean;
  error?: string;
  timestamp?: number;
  content?: string;
  finishReason?: string;
  toolCalls?: ToolCallFrame[];
}

interface ToolCallFrame {
  id?: string;
  name?: string;
  arguments: string;
}

function parseSse(raw: string): { events: EventSourceMessage[]; findings: Finding[] } {
  const events: EventSourceMessage[] = [];
  const findings: Finding[] = [];
  const parser = createParser({
    maxBufferSize: 4 * 1024 * 1024,
    onEvent(event) { events.push(event); },
    onError(error) { findings.push(finding("error", "SSE parse error", error.message)); }
  });
  const normalized = raw.replace(/\r\n/g, "\n");
  parser.feed(normalized.endsWith("\n\n") ? normalized : `${normalized.replace(/\n?$/, "")}\n\n`);
  parser.reset({ consume: true });
  return { events, findings };
}

function parseNdjson(raw: string): { events: EventSourceMessage[]; findings: Finding[] } {
  const events: EventSourceMessage[] = [];
  const findings: Finding[] = [];
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  lines.forEach((line, index) => {
    if (!line.trim()) return;
    try {
      JSON.parse(line);
      events.push({ data: line });
    } catch (cause) {
      findings.push(finding("error", "NDJSON line is not valid JSON", errorMessage(cause), `lines[${index}]`));
      events.push({ data: line });
    }
  });
  return { events, findings };
}

function timestampOf(record: Record<string, unknown>): number | undefined {
  for (const key of ["timestamp", "created", "time", "ts"]) {
    const value = record[key];
    if (typeof value === "number" && Number.isFinite(value)) return value < 10_000_000_000 ? value * 1_000 : value;
    if (typeof value === "string") {
      const parsed = Date.parse(value);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return undefined;
}

function openAiFrame(record: Record<string, unknown>): Pick<Frame, "content" | "finishReason" | "toolCalls"> {
  const choices = Array.isArray(record.choices) ? record.choices : [];
  const first = asRecord(choices[0]);
  const delta = asRecord(first?.delta);
  const message = asRecord(first?.message);
  const contentValue = delta?.content ?? message?.content;
  const content = typeof contentValue === "string" ? contentValue : undefined;
  const finishReasonValue = first?.finish_reason ?? first?.finishReason;
  const finishReason = typeof finishReasonValue === "string" ? finishReasonValue : undefined;
  const rawCalls = delta?.tool_calls ?? message?.tool_calls;
  const toolCalls: ToolCallFrame[] = [];
  if (Array.isArray(rawCalls)) {
    for (const rawCall of rawCalls) {
      const call = asRecord(rawCall);
      const fn = asRecord(call?.function);
      const id = typeof call?.id === "string" ? call.id : undefined;
      const name = typeof fn?.name === "string" ? fn.name : undefined;
      const args = typeof fn?.arguments === "string" ? fn.arguments : "";
      toolCalls.push({ id, name, arguments: args });
    }
  }
  return { content, finishReason, toolCalls };
}

function anthropicFrame(record: Record<string, unknown>): Pick<Frame, "content" | "finishReason" | "toolCalls"> {
  const type = typeof record.type === "string" ? record.type : "";
  const delta = asRecord(record.delta);
  const content = type === "content_block_delta" && typeof delta?.text === "string" ? delta.text : undefined;
  const stopReason = typeof delta?.stop_reason === "string" ? delta.stop_reason : undefined;
  const finishReason = typeof record.stop_reason === "string" ? record.stop_reason : stopReason;
  const partialJson = type === "content_block_delta" && typeof delta?.partial_json === "string" ? delta.partial_json : "";
  return {
    content,
    finishReason,
    toolCalls: partialJson ? [{ arguments: partialJson }] : undefined
  };
}

export function analyzeLlmStream(raw: string, format: "auto" | "sse" | "ndjson"): InspectionResult {
  if (!raw.trim()) throw new InspectionError("Paste an SSE or NDJSON stream.");
  let selected = format;
  if (selected === "auto") selected = /^\s*(?:event|data|id|retry):/m.test(raw) || /\n\s*\n/.test(raw) ? "sse" : "ndjson";
  const parsed = selected === "sse" ? parseSse(raw) : parseNdjson(raw);
  const findings = [...parsed.findings];
  const frames: Frame[] = parsed.events.map((event, index) => {
    let json: unknown;
    let validJson = true;
    let error: string | undefined;
    try { json = JSON.parse(event.data); } catch (cause) {
      validJson = false;
      error = errorMessage(cause);
      findings.push(finding("error", "Frame payload is not JSON", error, `frames[${index}].data`));
    }
    const record = asRecord(json);
    let content: string | undefined;
    let finishReason: string | undefined;
    let toolCalls: ToolCallFrame[] | undefined;
    if (record) {
      const openAi = openAiFrame(record);
      const anthropic = anthropicFrame(record);
      content = openAi.content ?? anthropic.content;
      finishReason = openAi.finishReason ?? anthropic.finishReason;
      toolCalls = openAi.toolCalls ?? anthropic.toolCalls;
    }
    return {
      index,
      kind: selected,
      event: event.event,
      id: event.id,
      data: event.data,
      json,
      validJson,
      error,
      timestamp: record ? timestampOf(record) : undefined,
      content,
      finishReason,
      toolCalls
    };
  });

  const contentFrames = frames.filter((frame) => typeof frame.content === "string" && frame.content.length > 0);
  const timestamped = contentFrames.filter((frame) => frame.timestamp !== undefined);
  const firstTimestamp = timestamped[0]?.timestamp;
  const lastTimestamp = timestamped.at(-1)?.timestamp;
  const earliestTimestamp = frames.reduce<number | undefined>((earliest, frame) => frame.timestamp === undefined ? earliest : earliest === undefined ? frame.timestamp : Math.min(earliest, frame.timestamp), undefined);
  const ttft = firstTimestamp !== undefined && earliestTimestamp !== undefined ? firstTimestamp - earliestTimestamp : undefined;
  const intervals: number[] = [];
  for (let index = 1; index < timestamped.length; index += 1) {
    const previous = timestamped[index - 1].timestamp;
    const current = timestamped[index].timestamp;
    if (previous !== undefined && current !== undefined) intervals.push(current - previous);
  }

  const toolGroups = new Map<string, { name?: string; arguments: string; frames: number[] }>();
  frames.forEach((frame) => {
    for (const call of frame.toolCalls ?? []) {
      const key = call.id ?? call.name ?? `tool-${toolGroups.size + 1}`;
      const current = toolGroups.get(key) ?? { name: call.name, arguments: "", frames: [] };
      current.arguments += call.arguments;
      if (call.name) current.name = call.name;
      current.frames.push(frame.index);
      toolGroups.set(key, current);
    }
  });
  const toolCalls = Array.from(toolGroups.entries()).map(([id, value]) => {
    let validArguments = true;
    try { JSON.parse(value.arguments || "{}"); } catch { validArguments = false; }
    if (!validArguments) findings.push(finding("error", "Tool-call arguments are incomplete or malformed", `The accumulated arguments for ${id} are not valid JSON.`, id));
    return { id, ...value, validArguments };
  });

  const finishReasons = frames.map((frame) => frame.finishReason).filter((value): value is string => Boolean(value));
  const usageFrame = frames.map((frame) => asRecord(frame.json)?.usage).find((value) => value !== undefined);
  const text = contentFrames.map((frame) => frame.content).join("");
  const usage = asRecord(usageFrame);
  if (text && !finishReasons.length) findings.push(finding("info", "No finish marker found", "The stream does not contain a recognized finish_reason or stop_reason."));
  if (toolCalls.some((call) => !call.validArguments)) findings.push(finding("error", "Malformed tool call", "At least one streamed tool call never formed valid JSON arguments."));

  return {
    summary: {
      format: selected,
      frameCount: frames.length,
      validFrameCount: frames.filter((frame) => frame.validJson).length,
      contentFrameCount: contentFrames.length,
      contentCharacters: text.length,
      finishReasons,
      firstContentTimestamp: firstTimestamp,
      lastContentTimestamp: lastTimestamp,
      ttftMs: ttft,
      averageInterChunkMs: intervals.length ? intervals.reduce((sum, value) => sum + value, 0) / intervals.length : undefined,
      toolCallCount: toolCalls.length,
      usage
    },
    findings,
    data: { frames, toolCalls }
  };
}
