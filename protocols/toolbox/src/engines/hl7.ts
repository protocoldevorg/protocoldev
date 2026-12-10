/**
 * Inspector of the messages of HL7 v2 and of the documents of FHIR.
 *
 * A message of HL7 v2 is a series of segments of pipe-separated fields, of
 * tilde-separated repetitions, of caret-separated components, and of
 * ampersand-separated subcomponents. A field holds a name, a code, or a
 * date, and the standard gives every field a name, a type, and often a table
 * of the codes that it accepts. The engine names every field, reads the
 * codes of the tables, tells what the message holds, and points at the
 * mistakes that break the receivers: a field that the standard requires and
 * that is missing, a segment that the structure of the message does not
 * allow, or a message whose version nobody knows.
 *
 * The identifiers of a patient travel in clear text, in the name, in the
 * address, in the telephone numbers, in the date of birth, and in the numbers
 * of the medical record. The engine lists every field that holds them and
 * builds a copy of the message with them replaced, so that it may be shared.
 * The same holds for the documents of FHIR, whose elements of the narrative
 * and of the demographic data carry the same information.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { HL7_FIELDS, HL7_MESSAGES, HL7_TABLES } from "./hl7-tables";

export type Hl7Mode = "v2" | "fhir";

export interface Hl7Input {
  mode: Hl7Mode;
  /** The message of HL7 v2, or the document of FHIR, as text. */
  payload: string;
}

/** The characters that encode the structure of a message of HL7 v2. */
interface EncodingCharacters {
  field: string;
  component: string;
  repetition: string;
  escape: string;
  subcomponent: string;
}

/** The text that replaces an identifier in the copy that may be shared. */
const REDACTED = "[redacted]";

/** The default characters, the ones of the standard. */
const DEFAULT_ENCODING: EncodingCharacters = {
  field: "|",
  component: "^",
  repetition: "~",
  escape: "\\",
  subcomponent: "&"
};

/**
 * The fields that hold the identifiers of a patient, of a relative, or of a
 * member of the staff, per segment.
 *
 * The list follows the definitions of the standard: the identifiers, the
 * names, the addresses, the telephone numbers, the dates of birth, and the
 * numbers of the visits.
 */
const PHI_FIELDS: Record<string, number[]> = {
  EVN: [2, 6, 14],
  PID: [3, 4, 5, 6, 7, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 27, 29, 30, 32, 33, 38, 39, 40],
  NK1: [2, 3, 4, 5, 6, 12, 13, 14, 30, 31, 32, 33],
  PV1: [7, 8, 9, 10, 11, 12, 13, 14, 17, 18, 19, 50],
  PV2: [3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 16, 20, 21, 22, 24, 25, 40, 41],
  OBR: [6, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 32, 33, 44, 45, 46],
  OBX: [18, 19, 20, 21, 25],
  ORC: [2, 3, 4, 9, 12, 14, 15, 16, 17, 21, 22, 24, 25],
  IN1: [2, 3, 4, 5, 12, 36, 37, 49, 50, 51, 52, 53, 54],
  AL1: [3, 4, 5, 6],
  DG1: [3, 4, 5, 6, 17, 18],
  SPM: [2, 3, 4, 5, 6, 7, 8, 17, 18],
  PR1: [2, 3, 4, 5, 6, 7, 14, 15, 16, 17],
  RXA: [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27],
  RXR: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
  FT1: [4, 6, 7, 8, 9, 10]
};

/**
 * The shapes of the values that carry an identifier, wherever they travel.
 *
 * The fields of the list above are known, but a receiver also writes the
 * identifiers of a patient in the notes, in the comments, and in the fields
 * that the sender did not expect.
 */
const PHI_SHAPES: Array<{ name: string; pattern: RegExp }> = [
  { name: "a social security number", pattern: /\b\d{3}-\d{2}-\d{4}\b/u },
  { name: "an address of electronic mail", pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/u },
  { name: "a number of a credit card", pattern: /\b(?:\d[ -]*?){13,19}\b/u }
];

/**
 * The elements of FHIR that carry the identifiers of a patient.
 *
 * The elements of the narrative carry a copy of the whole story, so they
 * must be treated as identifiers too.
 */
const FHIR_PHI_ELEMENTS = new Set([
  "name",
  "identifier",
  "telecom",
  "address",
  "birthDate",
  "deceasedDate",
  "deceasedBoolean",
  "maritalStatus",
  "contact",
  "text",
  "photo",
  "communication",
  "emergency",
  "insurance",
  "coverage",
  "signature",
  "note",
  "conclusion"
]);

/** The elements of FHIR that point at another resource. */
const FHIR_REFERENCE_ELEMENTS = new Set([
  "subject",
  "patient",
  "individual",
  "actor",
  "performer",
  "participant",
  "beneficiary",
  "generalPractitioner",
  "managingOrganization",
  "location",
  "serviceProvider",
  "responsible",
  "partOf",
  "basedOn",
  "encounter",
  "requestor",
  "recipient",
  "source",
  "target"
]);

/** Tells the shape of an identifier that a value carries. */
function phiShape(value: string): string | undefined {
  for (const shape of PHI_SHAPES) {
    if (shape.pattern.test(value)) return shape.name;
  }
  return undefined;
}

/**
 * Reads the characters that encode the structure of a message.
 *
 * They sit in the second field of the header, and the standard sets them to
 * the characters that the sender used in every segment of the message.
 */
function readEncoding(header: string): EncodingCharacters {
  const field = header[3] ?? DEFAULT_ENCODING.field;
  const encoding = header.slice(4, 8);
  if (encoding.length < 4) return { ...DEFAULT_ENCODING, field };
  return {
    field,
    component: encoding[0] ?? DEFAULT_ENCODING.component,
    repetition: encoding[1] ?? DEFAULT_ENCODING.repetition,
    escape: encoding[2] ?? DEFAULT_ENCODING.escape,
    subcomponent: encoding[3] ?? DEFAULT_ENCODING.subcomponent
  };
}

/**
 * Replaces the sequences of escape by the characters that they name.
 *
 * The sequences \F\, \S\, \T\, \R\, and \E\ stand for the characters of the
 * structure, and the sequence \Xhh..\ stands for the bytes of a hexadecimal
 * number.
 */
function unescapeValue(value: string, encoding: EncodingCharacters): string {
  if (!value.includes(encoding.escape)) return value;
  let result = "";
  let index = 0;
  while (index < value.length) {
    const character = value[index];
    if (character !== encoding.escape) {
      result += character;
      index += 1;
      continue;
    }
    const end = value.indexOf(encoding.escape, index + 1);
    if (end < 0) {
      result += value.slice(index);
      break;
    }
    const sequence = value.slice(index + 1, end);
    const named: Record<string, string> = {
      F: encoding.field,
      S: encoding.component,
      T: encoding.subcomponent,
      R: encoding.repetition,
      E: encoding.escape
    };
    if (sequence.length === 1 && named[sequence]) {
      result += named[sequence];
    } else if (/^X[0-9A-Fa-f]+$/u.test(sequence)) {
      const hex = sequence.slice(1);
      const bytes: number[] = [];
      for (let position = 0; position + 1 < hex.length; position += 2) {
        bytes.push(Number.parseInt(hex.slice(position, position + 2), 16));
      }
      result += new TextDecoder().decode(new Uint8Array(bytes));
    } else {
      result += value.slice(index, end + 1);
    }
    index = end + 1;
  }
  return result;
}

interface Hl7FieldValue {
  position: number;
  name?: string;
  table?: string;
  /** The raw text of the field. */
  raw: string;
  /** The text of the field, with the sequences of escape resolved. */
  value: string;
  /** The components of the first repetition. */
  components: string[];
  /** The repetitions of the field, each a list of components. */
  repetitions: string[][];
  /** The description of the code, when the field holds one. */
  coded?: { code: string; description: string };
  /** The field holds an identifier of a patient. */
  phi?: string;
}

interface Hl7SegmentValue {
  type: string;
  index: number;
  /** The raw text of the segment. */
  raw: string;
  fields: Hl7FieldValue[];
}

/** The names of the fields of the version of the standard, with a fallback. */
function fieldsOf(version: string, segment: string): Record<string, { name: string; table?: string; required?: boolean }> {
  return HL7_FIELDS[version]?.[segment] ?? HL7_FIELDS["2.5.1"]?.[segment] ?? {};
}

/**
 * Reads the code of a field, and its description in the table of the
 * standard.
 */
function readCode(value: string, table: string | undefined): { code: string; description: string } | undefined {
  if (!table) return undefined;
  const code = value.split("^")[0] ?? "";
  if (!code) return undefined;
  const description = HL7_TABLES[table]?.values[code];
  if (!description) return undefined;
  return { code, description };
}

/** Reads the fields of a segment. */
function readSegment(line: string, index: number, encoding: EncodingCharacters, isHeader: boolean): Hl7SegmentValue {
  const parts = line.split(encoding.field);
  const type = (parts[0] ?? "").trim();
  const fields: Hl7FieldValue[] = [];

  if (isHeader) {
    fields.push({ position: 1, name: "Field Separator", raw: encoding.field, value: encoding.field, components: [encoding.field], repetitions: [[encoding.field]] });
  }

  for (let part = 1; part < parts.length; part += 1) {
    const raw = parts[part] ?? "";
    const position = isHeader ? part + 1 : part;
    // The second field of the header holds the characters of the structure,
    // so it is never split by them.
    const primitive = isHeader && position === 2;
    const repetitions = primitive
      ? [[raw]]
      : raw.split(encoding.repetition).map((repetition) => repetition.split(encoding.component));
    const components = repetitions[0] ?? [""];
    fields.push({
      position,
      raw,
      value: unescapeValue(raw, encoding),
      components: components.map((component) => unescapeValue(component, encoding)),
      repetitions: repetitions.map((repetition) => repetition.map((component) => unescapeValue(component, encoding)))
    });
  }

  return { type, index, raw: line, fields };
}

/**
 * Reads the segments of a message.
 *
 * The file of a batch carries the segments of the header of the file and of
 * the header of the batch, and every message of the batch follows.
 */
function readSegments(text: string): { segments: Hl7SegmentValue[]; encoding: EncodingCharacters } {
  const trimmed = text.replace(/^\u000b/u, "").replace(/\u001c.*$/su, "");
  const lines = trimmed.split(/\r\n|\r|\n/u).filter((line) => line.length > 0);
  if (!lines.length) throw new InspectionError("The payload holds no segment.");
  const header = lines[0] ?? "";
  const encoding = readEncoding(header);
  const segments = lines.map((line, index) => {
    // The header of a message, the header of a file, and the header of a
    // batch hold the field separator in their first field, so their fields
    // start one position later.
    const type = line.slice(0, 3);
    const offset = type === "MSH" || type === "FHS" || type === "BHS";
    return readSegment(line, index, encoding, offset);
  });
  return { segments, encoding };
}

/** The fields of a segment that the standard requires, and that are empty. */
function missingRequiredFields(segment: Hl7SegmentValue, version: string): string[] {
  const definitions = fieldsOf(version, segment.type);
  const missing: string[] = [];
  for (const field of segment.fields) {
    const definition = definitions[String(field.position)];
    if (!definition?.required) continue;
    if (field.raw !== "") continue;
    missing.push(`${segment.type}-${field.position} ${definition.name}`);
  }
  return missing;
}

/**
 * Checks the segments of a message against the structure of its type.
 *
 * The dictionary of the standard holds, for every type of message, the
 * segments that it holds, how many times it holds them, and in what order.
 */
function checkStructure(segments: Hl7SegmentValue[], structureName: string): { missing: string[]; unexpected: string[]; order: string[] } {
  const structure = HL7_MESSAGES[structureName];
  const missing: string[] = [];
  const unexpected: string[] = [];
  const order: string[] = [];
  if (!structure) return { missing, unexpected, order };

  const counts: Record<string, number> = {};
  for (const segment of segments) {
    counts[segment.type] = (counts[segment.type] ?? 0) + 1;
  }

  const expected = Object.entries(structure.segments).sort((left, right) => left[1].min - right[1].min);
  for (const [type, item] of expected) {
    const count = counts[type] ?? 0;
    if (count < item.min) missing.push(`${type} (the structure holds ${item.min})`);
    if (item.max > 0 && count > item.max) unexpected.push(`${type} (the structure holds at most ${item.max}, the message holds ${count})`);
  }
  for (const type of Object.keys(counts)) {
    if (!structure.segments[type]) unexpected.push(type);
  }

  const indexes = segments.map((segment) => structure.segments[segment.type]?.idx ?? Number.MAX_SAFE_INTEGER);
  for (let index = 1; index < indexes.length; index += 1) {
    if ((indexes[index] ?? 0) < (indexes[index - 1] ?? 0)) {
      order.push(segments[index]?.type ?? "?");
      break;
    }
  }

  return { missing, unexpected, order };
}

/** Reads the message of the header, when the payload holds one. */
function readHeader(segments: Hl7SegmentValue[]): Hl7SegmentValue | undefined {
  return segments.find((segment) => segment.type === "MSH");
}

/** The version of the standard that the header of the message declares. */
function readVersion(header: Hl7SegmentValue | undefined): string {
  const value = header?.fields.find((field) => field.position === 12)?.value ?? "";
  return value.trim();
}

/**
 * The name of the structure of the message.
 *
 * The third component of the field of the type of the message names the
 * structure, and the standard falls back on the type and on the event.
 */
function readStructureName(header: Hl7SegmentValue | undefined): string | undefined {
  const field = header?.fields.find((item) => item.position === 9);
  if (!field) return undefined;
  const components = field.components;
  const type = components[0]?.trim() ?? "";
  const event = components[1]?.trim() ?? "";
  const structure = components[2]?.trim() ?? "";
  if (structure) return structure;
  if (type && event) return `${type}_${event}`;
  return undefined;
}

/** The type and the event of the message. */
function readMessageType(header: Hl7SegmentValue | undefined): { type?: string; event?: string; structure?: string } {
  const field = header?.fields.find((item) => item.position === 9);
  if (!field) return {};
  return {
    type: field.components[0]?.trim() || undefined,
    event: field.components[1]?.trim() || undefined,
    structure: field.components[2]?.trim() || undefined
  };
}

/** The type of a field, for the message that the segment belongs to. */
function fieldType(value: string): string {
  if (!value) return "unknown";
  // The dates of HL7 v2 hold a year, a year and a month, a year, a month,
  // and a day, a year, a month, a day, and a time, or the same with the
  // seconds, and they may carry an offset.
  if (/^(?:[0-9]{4}|[0-9]{6}|[0-9]{8}|[0-9]{12}|[0-9]{14})(?:[.,][0-9]{1,4})?(?:[+-][0-9]{4})?$/u.test(value)) {
    return "a date or a time";
  }
  if (/^[A-Z]{1,3}[0-9]{1,4}$/u.test(value)) return "a code";
  if (/^[^@]*@[^@]*$/u.test(value)) return "an address of electronic mail";
  return "a text";
}

/**
 * Builds the copy of a message that may be shared.
 *
 * Every field that the list of the identifiers names is replaced, and so is
 * every value that carries the shape of an identifier.
 */
function redactSegments(segments: Hl7SegmentValue[]): { segments: Hl7SegmentValue[]; removed: number } {
  let removed = 0;
  const result = segments.map((segment) => {
    const positions = PHI_FIELDS[segment.type] ?? [];
    const fields = segment.fields.map((field) => {
      const known = positions.includes(field.position);
      const shape = field.raw ? phiShape(field.raw) : undefined;
      if (!known && !shape) return field;
      removed += 1;
      return {
        ...field,
        raw: REDACTED,
        value: REDACTED,
        components: field.components.map(() => REDACTED),
        repetitions: field.repetitions.map((repetition) => repetition.map(() => REDACTED)),
        phi: known ? "a known field of identifiers" : shape
      };
    });
    return { ...segment, fields };
  });
  return { segments: result, removed };
}

/** Reads a message of HL7 v2. */
function inspectV2(payload: string): InspectionResult {
  const { segments, encoding } = readSegments(payload);
  const findings: Finding[] = [];
  const header = readHeader(segments);

  if (!header) {
    findings.push(
      finding(
        "error",
        "The payload does not start with a header",
        "Every message of HL7 v2 starts with a segment MSH, which holds the characters that encode the structure and the details of the message."
      )
    );
  }

  const version = readVersion(header);
  const knownVersion = Boolean(HL7_FIELDS[version]);
  const messageType = readMessageType(header);
  const structureName = readStructureName(header);

  if (header && !knownVersion) {
    findings.push(
      finding(
        "warning",
        `The version ${version || "(none)"} of the standard is not in the dictionary`,
        `The inspector names the fields with the definitions of the version 2.5.1. The receiver of the message may expect other names.`
      )
    );
  }

  const batchSegments = segments.filter((segment) => segment.type === "FHS" || segment.type === "BHS" || segment.type === "FTS" || segment.type === "BTS");
  if (batchSegments.length) {
    findings.push(
      finding(
        "info",
        "The payload holds a batch",
        `The file holds ${batchSegments.filter((segment) => segment.type === "BHS").length} batch, and ${segments.filter((segment) => segment.type === "MSH").length} message.`
      )
    );
  }

  // The names of the fields, and the codes of the tables.
  let phiCount = 0;
  const phiFields: Array<{ segment: string; position: number; name?: string; value: string }> = [];
  for (const segment of segments) {
    const definitions = fieldsOf(version, segment.type);
    const positions = PHI_FIELDS[segment.type] ?? [];
    for (const field of segment.fields) {
      const definition = definitions[String(field.position)];
      field.name = definition?.name;
      field.table = definition?.table;
      const coded = readCode(field.value, field.table);
      if (coded) field.coded = coded;
      if (!positions.includes(field.position)) continue;
      if (!field.raw) continue;
      phiCount += 1;
      phiFields.push({ segment: segment.type, position: field.position, name: field.name, value: REDACTED });
    }
  }

  // The fields that the standard requires, and that are missing.
  const missing: string[] = [];
  for (const segment of segments) {
    if (segment.type === "MSH" || segment.type === "FHS" || segment.type === "BHS") continue;
    missing.push(...missingRequiredFields(segment, version));
  }
  if (missing.length) {
    findings.push(
      finding(
        "error",
        `${missing.length} field that the standard requires ${missing.length === 1 ? "is" : "are"} empty`,
        `The receiver of the message will reject it: ${missing.slice(0, 4).join(", ")}${missing.length > 4 ? "…" : ""}.`
      )
    );
  }

  // The structure of the message.
  const structure = structureName ? checkStructure(segments, structureName) : { missing: [], unexpected: [], order: [] };
  if (structureName && HL7_MESSAGES[structureName]) {
    if (structure.missing.length) {
      findings.push(
        finding(
          "error",
          `The message misses ${structure.missing.length} segment of the structure ${structureName}`,
          `The structure holds: ${structure.missing.join(", ")}.`
        )
      );
    }
    if (structure.unexpected.length) {
      findings.push(
        finding(
          "warning",
          `The message holds ${structure.unexpected.length} segment that the structure ${structureName} does not allow`,
          `For example: ${structure.unexpected.slice(0, 4).join(", ")}.`
        )
      );
    }
    if (structure.order.length) {
      findings.push(
        finding(
          "warning",
          "The segments of the message are not in the order of the structure",
          `The segment ${structure.order[0]} comes before a segment that the structure places after it.`
        )
      );
    }
  } else if (structureName) {
    findings.push(
      finding(
        "info",
        `The structure ${structureName} is not in the dictionary`,
        "The inspector checks the fields of the segments, but it cannot check the structure of the message."
      )
    );
  }

  // The characters of the structure, in every segment.
  const oddSegments = segments.filter((segment) => !segment.raw.includes(encoding.field));
  if (oddSegments.length) {
    findings.push(
      finding(
        "warning",
        `${oddSegments.length} segment does not use the field separator of the header`,
        `The header declares "${encoding.field}".`
      )
    );
  }

  if (phiCount) {
    findings.push(
      finding(
        "warning",
        `The message holds ${phiCount} field that carry the identifiers of a patient`,
        `For example ${phiFields[0]?.segment}-${phiFields[0]?.position} (${phiFields[0]?.name}). The copy that the inspector builds replaces them.`
      )
    );
  }

  const codedValues: Array<{ segment: string; position: number; name?: string; code: string; description: string }> = [];
  for (const segment of segments) {
    for (const field of segment.fields) {
      if (!field.coded) continue;
      codedValues.push({
        segment: segment.type,
        position: field.position,
        name: field.name,
        code: field.coded.code,
        description: field.coded.description
      });
    }
  }

  findings.push(
    finding(
      "ok",
      "The message was read",
      `The message holds ${segments.length} segment, the version ${version || "unknown"} of the standard, and the type ${messageType.type ?? "?"}^${messageType.event ?? "?"}.`
    )
  );

  const redacted = redactSegments(segments);

  return {
    summary: {
      segments: segments.length,
      version: version || "unknown",
      messageType: messageType.type ?? "unknown",
      triggerEvent: messageType.event ?? "unknown",
      structure: structureName ?? "unknown",
      fields: segments.reduce((total, segment) => total + segment.fields.length, 0),
      codedValues: codedValues.length,
      phiFields: phiCount,
      redactedFields: redacted.removed,
      missingRequiredFields: missing.length
    },
    findings,
    data: {
      encoding,
      segments: segments.map((segment) => ({
        type: segment.type,
        index: segment.index,
        fields: segment.fields
          .filter((field) => field.raw !== "" || field.coded)
          .map((field) => {
            // The values of the identifiers are not written again in the
            // result, so that it may be pasted into a ticket.
            const phi = positionsArePhi(segment.type, field.position);
            return {
              position: field.position,
              name: field.name,
              value: phi ? REDACTED : field.value,
              components: phi ? field.components.map(() => REDACTED) : field.components,
              coded: field.coded,
              type: fieldType(field.value),
              phi
            };
          })
      })),
      codedValues,
      phiFields,
      redacted: redacted.segments.map((segment) => ({
        type: segment.type,
        text: segment.fields.map((field) => field.raw).join("|")
      }))
    }
  };
}

/** Tells whether a field holds an identifier of a patient. */
function positionsArePhi(segment: string, position: number): boolean {
  return (PHI_FIELDS[segment] ?? []).includes(position);
}

/**
 * Reads the elements of a document of FHIR.
 *
 * The engine walks the resource and the resources of a bundle, and notes
 * every element that carries an identifier of a patient, and every reference
 * to another resource.
 */
function walkFhir(
  value: unknown,
  path: string,
  elements: Array<{ path: string; name: string; value: string; phi: boolean; reference?: string }>,
  references: Array<{ path: string; reference: string }>,
  seen: Set<unknown>,
  inheritedPhi = false
): void {
  if (value === null || value === undefined) return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => walkFhir(item, `${path}[${index}]`, elements, references, seen, inheritedPhi));
    return;
  }
  if (typeof value !== "object") return;
  if (seen.has(value)) return;
  seen.add(value);
  const record = value as Record<string, unknown>;
  for (const [key, item] of Object.entries(record)) {
    const itemPath = path ? `${path}.${key}` : key;
    const phi = inheritedPhi || FHIR_PHI_ELEMENTS.has(key);
    if (typeof item === "string") {
      elements.push({ path: itemPath, name: key, value: item, phi });
      if (FHIR_REFERENCE_ELEMENTS.has(key) && /^[A-Za-z]+\/[^/]+$/u.test(item)) {
        references.push({ path: itemPath, reference: item });
      }
      continue;
    }
    if (item && typeof item === "object" && !Array.isArray(item)) {
      const nested = item as Record<string, unknown>;
      if (typeof nested.reference === "string") {
        references.push({ path: `${itemPath}.reference`, reference: nested.reference });
      }
    }
    walkFhir(item, itemPath, elements, references, seen, phi);
  }
}

/**
 * Builds the copy of a document of FHIR that may be shared.
 *
 * The elements that carry an identifier are replaced, and so is the
 * narrative, which holds a copy of the whole story.
 */
function redactFhir(value: unknown): { value: unknown; removed: number } {
  let removed = 0;
  const walk = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(walk);
    if (!item || typeof item !== "object") return item;
    const record = item as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(record)) {
      if (FHIR_PHI_ELEMENTS.has(key)) {
        removed += 1;
        result[key] = REDACTED;
        continue;
      }
      result[key] = walk(child);
    }
    return result;
  };
  return { value: walk(value), removed };
}

/** Reads a document of FHIR. */
function inspectFhir(payload: string): InspectionResult {
  let document: unknown;
  try {
    document = JSON.parse(payload);
  } catch (error) {
    throw new InspectionError(`The document of FHIR is not JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    throw new InspectionError("The document of FHIR is not a resource.");
  }
  const record = document as Record<string, unknown>;
  const resourceType = typeof record.resourceType === "string" ? record.resourceType : undefined;
  if (!resourceType) {
    throw new InspectionError("The document of FHIR has no field resourceType, so it is not a resource.");
  }
  const id = typeof record.id === "string" ? record.id : undefined;

  const findings: Finding[] = [];
  const elements: Array<{ path: string; name: string; value: string; phi: boolean; reference?: string }> = [];
  const references: Array<{ path: string; reference: string }> = [];
  walkFhir(record, "", elements, references, new Set());

  const phiElements = elements.filter((element) => element.phi);
  const narrative = record.text as Record<string, unknown> | undefined;
  const narrativeText = typeof narrative?.div === "string" ? narrative.div : undefined;

  if (id && !/^[A-Za-z0-9.-]{1,64}$/u.test(id)) {
    findings.push(
      finding(
        "warning",
        "The identifier of the resource holds characters that FHIR does not allow",
        "The identifier of a resource holds letters, digits, the point, and the dash."
      )
    );
  }

  const bundleEntries = Array.isArray(record.entry) ? (record.entry as unknown[]) : [];
  if (bundleEntries.length) {
    const kinds = new Set<string>();
    for (const entry of bundleEntries) {
      const resource = (entry as Record<string, unknown> | undefined)?.resource as Record<string, unknown> | undefined;
      if (resource && typeof resource.resourceType === "string") kinds.add(resource.resourceType);
    }
    findings.push(
      finding(
        "info",
        `The bundle holds ${bundleEntries.length} entry`,
        `The resources of the bundle are: ${[...kinds].join(", ") || "none"}.`
      )
    );
  }

  if (phiElements.length) {
    findings.push(
      finding(
        "warning",
        `The document holds ${phiElements.length} element that carry the identifiers of a patient`,
        `For example ${phiElements[0]?.path} (${phiElements[0]?.name}). The copy that the inspector builds replaces them.`
      )
    );
  }
  if (narrativeText && /[A-Za-z0-9]/u.test(narrativeText)) {
    findings.push(
      finding(
        "warning",
        "The narrative of the document repeats the information of the patient",
        "The field text.div holds a rendering of the resource, and it carries the names and the identifiers that the elements hold."
      )
    );
  }
  if (references.length) {
    findings.push(
      finding(
        "info",
        `The document holds ${references.length} reference`,
        `For example ${references[0]?.path} points at ${references[0]?.reference}.`
      )
    );
  }

  findings.push(
    finding(
      "ok",
      "The document was read",
      `The document holds the resource ${resourceType}${id ? `/${id}` : ""}, with ${elements.length} element that carry a value.`
    )
  );

  const redacted = redactFhir(record);

  return {
    summary: {
      resourceType,
      id: id ?? "none",
      elements: elements.length,
      phiElements: phiElements.length,
      references: references.length,
      bundleEntries: bundleEntries.length
    },
    findings,
    data: {
      resourceType,
      id: id ?? null,
      elements: elements.map((element) => ({
        path: element.path,
        name: element.name,
        value: element.phi ? REDACTED : element.value,
        phi: element.phi
      })),
      phiElements: phiElements.map((element) => ({ path: element.path, name: element.name, value: REDACTED })),
      references,
      redacted: redacted.value
    }
  };
}

/** Reads a message of HL7 v2, or a document of FHIR. */
export function inspectHl7(input: Hl7Input): InspectionResult {
  const payload = input.payload ?? "";
  if (!payload.trim()) throw new InspectionError("The payload is empty.");
  if (input.mode === "fhir") return inspectFhir(payload);
  return inspectV2(payload);
}
