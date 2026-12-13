/**
 * Inspector of the tables of Apache Iceberg and of Delta Lake.
 *
 * Both formats keep the history of a table in the files of its metadata:
 * Apache Iceberg writes a JSON of the metadata of the table, a list of
 * manifests in Avro that names the files of every snapshot, and the
 * manifests themselves; Delta Lake writes one JSON per commit in the folder
 * `_delta_log`, and every line of every commit is an action.
 *
 * The inspector reads those files, tells the snapshots from one another,
 * follows the chain of the parents, shows the partitions and their bounds,
 * names the files that every commit added and every commit removed, and
 * follows the evolution of the schema. The files are read in the browser
 * and never uploaded.
 */

import JSONbigFactory from "json-bigint";
import {
  avroTypeName,
  readAvroFile,
  type AvroFile,
  type AvroSchema,
  type AvroValue
} from "./avro";
import {
  asRecord,
  finding,
  InspectionError,
  type Finding,
  type InspectionResult
} from "./common";

export type LakeMode = "auto" | "iceberg-metadata" | "iceberg-manifest" | "delta";

export interface LakeInput {
  mode: LakeMode;
  /** The metadata, the manifest, or the commit, as a file, as hexadecimal, or as Base64. */
  payload: string;
}

/** The statuses of the entries of a manifest of Iceberg. */
const MANIFEST_STATUS: Record<number, { name: string; detail: string }> = {
  0: { name: "EXISTING", detail: "the file was already in the table before this snapshot" },
  1: { name: "ADDED", detail: "the file was added by this snapshot" },
  2: { name: "DELETED", detail: "the file was removed by this snapshot" }
};

/** The contents of a manifest of Iceberg. */
const MANIFEST_CONTENT: Record<number, { name: string; detail: string }> = {
  0: { name: "data", detail: "the manifest holds the files of the data" },
  1: { name: "deletes", detail: "the manifest holds the files of the deletions" }
};

/** The operations that a commit of Delta Lake can declare. */
const DELTA_OPERATIONS: Record<string, string> = {
  WRITE: "the commit wrote files",
  DELETE: "the commit deleted files",
  UPDATE: "the commit rewrote files",
  MERGE: "the commit merged files",
  CREATE_TABLE: "the commit created the table",
  REPLACE_TABLE: "the commit replaced the table",
  CREATE_OR_REPLACE_TABLE: "the commit created or replaced the table",
  RESTORE: "the commit restored an old version of the table",
  OPTIMIZE: "the commit rewrote the files in fewer of them",
  VACUUM_START: "the commit began the removal of the files that no table uses",
  VACUUM_END: "the commit ended the removal of the files that no table uses",
  SET_TABLE_PROPERTIES: "the commit changed the properties of the table",
  UNSET_TABLE_PROPERTIES: "the commit removed a property of the table",
  ADD_COLUMNS: "the commit added a column to the schema",
  CHANGE_COLUMN: "the commit changed a column of the schema",
  UPGRADE_PROTOCOL: "the commit raised the version of the protocol",
  ADD_PARTITION: "the commit added a partition to the table",
  DROP_PARTITION: "the commit removed a partition of the table",
  SET_PARTITION: "the commit changed a partition of the table",
  CLONE: "the commit copied the table"
};

/** The formats of the files of data that a table can hold. */
const FILE_FORMATS: Record<string, string> = {
  AVRO: "Avro",
  ORC: "ORC",
  PARQUET: "Parquet",
  PUFFIN: "Puffin"
};

/** The reader of the bytes that the tool receives. */
interface Source {
  bytes: Uint8Array | null;
  text: string;
}

/**
 * Parses a JSON without losing the digits of the numbers that are too large
 * for a number of JavaScript: the identifiers of the snapshots of Iceberg
 * are such numbers, and a reader that rounds them names another snapshot.
 */
const JSONbig = JSONbigFactory({ storeAsString: true });

/** Decodes a string of Base64, and returns null when it is not one. */
function tryBase64(raw: string): Uint8Array | null {
  const normalized = raw.replace(/-/gu, "+").replace(/_/gu, "/");
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    return null;
  }
}

/** Reads the payload of the tool: a file, a hexadecimal string, a Base64 string, or a text. */
function readSource(payload: string): Source {
  const raw = (payload ?? "").trim();
  if (!raw) throw new InspectionError("The tool needs the metadata, the manifest, or the commit to read.");
  if (raw.startsWith("{") || raw.startsWith("[")) return { bytes: null, text: raw };

  // A file of Avro begins with its magic bytes; the reader looks for them
  // before it guesses whether the text is hexadecimal or Base64, because a
  // string of Base64 can look like a string of hexadecimal.
  const decoded = tryBase64(raw);
  if (decoded && decoded.length >= 4 && decoded[0] === 0x4f && decoded[1] === 0x62) {
    return { bytes: decoded, text: "" };
  }

  const compact = raw.replace(/[\s:]/gu, "");
  if (/^(?:[0-9a-f]{2})+$/iu.test(compact)) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return { bytes, text: "" };
  }
  if (decoded) return { bytes: decoded, text: "" };
  throw new InspectionError("The payload is neither JSON, nor hexadecimal, nor Base64.");
}

/** Turns the values that the reader of Avro returns into values that JSON can carry. */
function toPlain(value: AvroValue): unknown {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array) return bytesToText(value);
  if (Array.isArray(value)) return value.map((item) => toPlain(item));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, toPlain(item)]));
  }
  return value;
}

/** Shows a sequence of bytes as a text when it holds one, and as hexadecimal otherwise. */
function bytesToText(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) {
    if (byte < 0x20 || byte > 0x7e) return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
    text += String.fromCharCode(byte);
  }
  return text;
}

/** The fields of a schema of Iceberg, with their identifiers. */
interface IcebergField {
  id: number | null;
  name: string;
  type: string;
  required: boolean;
}

/** Reads the fields of a schema of Iceberg. */
function readIcebergSchema(schema: Record<string, unknown>): IcebergField[] {
  const fields = Array.isArray(schema.fields) ? schema.fields : [];
  return fields.map((field) => {
    const record = asRecord(field) ?? {};
    const type = record.type;
    const nested = typeof type === "object" && type !== null ? asRecord(type) : null;
    return {
      id: typeof record.id === "number" ? record.id : null,
      name: typeof record.name === "string" ? record.name : "?",
      type: typeof type === "string" ? type : nested && typeof nested.type === "string" ? nested.type : "struct",
      required: record.required === true
    };
  });
}

/** The number of a value, or null. */
function numberOf(value: unknown): number | null {
  if (typeof value === "number") return value;
  if (typeof value === "bigint") return Number(value);
  if (typeof value === "string" && /^-?\d+$/u.test(value)) return Number(value);
  return null;
}

/**
 * The identifier of a value, as a text.
 *
 * The identifiers of the snapshots of Iceberg do not fit in a number of
 * JavaScript; the reader keeps them as a text so that every digit stays.
 */
function idOf(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") return String(value);
  return null;
}

/** The text of a value, or null. */
function textOf(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/**
 * Inspects a table of Apache Iceberg, or a table of Delta Lake.
 *
 * @param input - The mode and the payload of the tool.
 * @returns The summary, the findings, and the details of the table.
 */
export function inspectLake(input: LakeInput): InspectionResult {
  const source = readSource(input.payload);
  const mode = input.mode ?? "auto";

  if (source.bytes && source.bytes.length >= 4 && source.bytes[0] === 0x4f && source.bytes[1] === 0x62) {
    if (mode === "delta") throw new InspectionError("The payload is a file of Avro, and not a commit of Delta Lake.");
    return inspectIcebergManifest(source.bytes);
  }

  const text = source.text || new TextDecoder().decode(source.bytes ?? new Uint8Array());

  // A single JSON object: the metadata of a table of Iceberg, or a commit of
  // Delta Lake that holds one action.
  const single = tryParse(text);
  const first = Array.isArray(single) ? asRecord(single[0]) : asRecord(single);
  if (first) {
    const isIceberg = "table-uuid" in first || ("format-version" in first && "snapshots" in first);
    const isDelta = Object.keys(first).some((key) =>
      ["protocol", "metaData", "add", "remove", "commitInfo", "txn", "cdc"].includes(key)
    );
    if (mode === "iceberg-metadata") {
      if (!isIceberg) throw new InspectionError("The payload is not the metadata of a table of Apache Iceberg.");
      return inspectIcebergMetadata(text);
    }
    if (mode === "iceberg-manifest") {
      throw new InspectionError("The payload is not a file of Avro; a manifest of Iceberg is a file of Avro.");
    }
    if (mode === "delta") {
      if (!isDelta) throw new InspectionError("The payload is not a commit of Delta Lake.");
      return inspectDelta(text);
    }
    if (isIceberg) return inspectIcebergMetadata(text);
    if (isDelta) return inspectDelta(text);
    throw new InspectionError(
      "The payload is neither the metadata of a table of Apache Iceberg, nor a commit of Delta Lake."
    );
  }

  // The log of Delta Lake writes one action per line.
  if (mode === "iceberg-metadata") {
    throw new InspectionError("The payload is not the metadata of a table of Apache Iceberg.");
  }
  if (mode === "iceberg-manifest") {
    throw new InspectionError("The payload is not a file of Avro; a manifest of Iceberg is a file of Avro.");
  }
  return inspectDelta(text);
}

/** Parses a JSON, and returns null when the text is not one. */
function tryParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Reads the metadata of a table of Apache Iceberg.
 *
 * @param text - The JSON of the metadata of the table.
 * @returns The summary, the findings, and the details of the table.
 */
export function inspectIcebergMetadata(text: string): InspectionResult {
  let parsed: unknown;
  try {
    parsed = JSONbig.parse(text);
  } catch (cause) {
    throw new InspectionError(
      `The metadata is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
    );
  }
  const metadata = asRecord(parsed);
  if (!metadata) throw new InspectionError("The metadata of the table must be a JSON object.");

  const findings: Finding[] = [];
  const schemas = (Array.isArray(metadata.schemas) ? metadata.schemas : [])
    .map((entry) => asRecord(entry))
    .filter((entry): entry is Record<string, unknown> => entry !== null)
    .map((entry) => ({
      id: numberOf(entry["schema-id"]),
      fields: readIcebergSchema(entry)
    }));
  const currentSchemaId = numberOf(metadata["current-schema-id"]);
  const specs = (Array.isArray(metadata["partition-specs"]) ? metadata["partition-specs"] : [])
    .map((entry) => asRecord(entry))
    .filter((entry): entry is Record<string, unknown> => entry !== null)
    .map((entry) => ({
      id: numberOf(entry["spec-id"]),
      fields: (Array.isArray(entry.fields) ? entry.fields : [])
        .map((field) => asRecord(field))
        .filter((field): field is Record<string, unknown> => field !== null)
        .map((field) => ({
          sourceId: numberOf(field["source-id"]),
          fieldId: numberOf(field["field-id"]),
          transform: textOf(field.transform),
          name: textOf(field.name)
        }))
    }));
  const snapshots = (Array.isArray(metadata.snapshots) ? metadata.snapshots : [])
    .map((entry) => asRecord(entry))
    .filter((entry): entry is Record<string, unknown> => entry !== null)
    .map((entry) => ({
      id: idOf(entry["snapshot-id"]),
      parentId: idOf(entry["parent-snapshot-id"]),
      sequenceNumber: numberOf(entry["sequence-number"]),
      timestamp: numberOf(entry["timestamp-ms"]),
      manifestList: textOf(entry["manifest-list"]),
      summary: asRecord(entry.summary) ?? {},
      schemaId: numberOf(entry["schema-id"])
    }));
  const currentSnapshotId = idOf(metadata["current-snapshot-id"]);
  const snapshotLog = (Array.isArray(metadata["snapshot-log"]) ? metadata["snapshot-log"] : [])
    .map((entry) => asRecord(entry))
    .filter((entry): entry is Record<string, unknown> => entry !== null)
    .map((entry) => ({ id: numberOf(entry["snapshot-id"]), timestamp: numberOf(entry["timestamp-ms"]) }));
  const metadataLog = (Array.isArray(metadata["metadata-log"]) ? metadata["metadata-log"] : [])
    .map((entry) => asRecord(entry))
    .filter((entry): entry is Record<string, unknown> => entry !== null)
    .map((entry) => ({
      file: textOf(entry["metadata-file"]),
      timestamp: numberOf(entry["timestamp-ms"])
    }));
  const refs = asRecord(metadata.refs) ?? {};

  // The chain of the parents tells which snapshot comes from which one.
  const byId = new Map(snapshots.map((snapshot) => [snapshot.id, snapshot]));
  const chain = (snapshot: (typeof snapshots)[number]): string[] => {
    const path: string[] = [];
    let current: (typeof snapshots)[number] | undefined = snapshot;
    while (current && !path.includes(current.id ?? "")) {
      path.push(current.id ?? "");
      current = current.parentId === null ? undefined : byId.get(current.parentId);
    }
    return path;
  };

  if (snapshots.length === 0) {
    findings.push(
      finding("info", "The table holds no snapshot", "The table was created and no file was written to it yet.")
    );
  }
  if (currentSnapshotId !== null && !byId.has(currentSnapshotId)) {
    findings.push(
      finding(
        "warning",
        "The current snapshot is not in the metadata",
        `The metadata names the snapshot ${currentSnapshotId} as the current one, but it does not describe it.`
      )
    );
  }
  if (schemas.length > 1) {
    findings.push(
      finding(
        "info",
        "The schema of the table changed",
        `The metadata holds ${schemas.length} schemas; the current one is the schema ${currentSchemaId ?? "?"}.`
      )
    );
  }
  for (const snapshot of snapshots) {
    const path = chain(snapshot);
    if (path.length > 1 && path.length !== snapshots.length && snapshot.id === currentSnapshotId) {
      findings.push(
        finding(
          "ok",
          "The chain of the snapshots is whole",
          `The current snapshot ${snapshot.id} goes back through ${path.length} snapshots.`
        )
      );
    }
  }
  const operations = new Set(
    snapshots.map((snapshot) => textOf(snapshot.summary.operation) ?? "").filter((value) => value !== "")
  );
  if (operations.size > 1) {
    findings.push(
      finding(
        "info",
        "The table went through several operations",
        `The snapshots declare the operations ${Array.from(operations).join(", ")}.`
      )
    );
  }
  const properties = asRecord(metadata.properties) ?? {};
  if (Object.keys(properties).length > 0) {
    findings.push(
      finding(
        "ok",
        "The table carries properties",
        `The metadata declares ${Object.keys(properties).length} properties, among them ${Object.keys(properties)
          .slice(0, 4)
          .join(", ")}.`
      )
    );
  }

  return {
    summary: {
      format: "Apache Iceberg",
      kind: "the metadata of the table",
      tableUuid: textOf(metadata["table-uuid"]),
      location: textOf(metadata.location),
      formatVersion: numberOf(metadata["format-version"]),
      schemas: schemas.length,
      snapshots: snapshots.length,
      currentSnapshotId,
      currentSchemaId,
      partitionSpecs: specs.length,
      properties: Object.keys(properties).length
    },
    findings,
    data: {
      table: {
        uuid: textOf(metadata["table-uuid"]),
        name: textOf(metadata.name),
        location: textOf(metadata.location),
        formatVersion: numberOf(metadata["format-version"]),
        lastUpdated: numberOf(metadata["last-updated-ms"]),
        lastColumnId: numberOf(metadata["last-column-id"]),
        lastSequenceNumber: numberOf(metadata["last-sequence-number"]),
        currentSnapshotId,
        currentSchemaId,
        defaultSpecId: numberOf(metadata["default-spec-id"]),
        defaultSortOrderId: numberOf(metadata["default-sort-order-id"]),
        properties
      },
      schemas: schemas.map((schema) => ({
        id: schema.id,
        fields: schema.fields,
        usedBySnapshots: snapshots
          .filter((snapshot) => snapshot.schemaId === schema.id)
          .map((snapshot) => snapshot.id)
      })),
      partitionSpecs: specs,
      snapshots: snapshots.map((snapshot) => ({
        ...snapshot,
        parents: chain(snapshot),
        operation: textOf(snapshot.summary.operation),
        summary: snapshot.summary
      })),
      snapshotLog,
      metadataLog,
      refs
    }
  };
}

/**
 * Reads a manifest of Apache Iceberg.
 *
 * @param bytes - The bytes of the file of Avro.
 * @returns The summary, the findings, and the details of the manifest.
 */
export function inspectIcebergManifest(bytes: Uint8Array): InspectionResult {
  const file = readAvroFile(bytes);
  const fields = schemaFields(file.schema);
  const names = fields.map((field) => field.name);
  const isList = names.includes("manifest_path");
  const isEntries = names.includes("status") || names.includes("data_file");
  const findings: Finding[] = [];

  if (!isList && !isEntries) {
    throw new InspectionError(
      `The file of Avro is not a manifest of Apache Iceberg; its fields are ${names.join(", ")}.`
    );
  }

  const summary: Record<string, unknown> = {
    format: "Apache Iceberg",
    kind: isList ? "the list of the manifests of a snapshot" : "the entries of a manifest",
    codec: file.codec,
    records: file.count,
    snapshotId: file.metadata["snapshot-id"] ?? null,
    sequenceNumber: file.metadata["sequence-number"] ?? null
  };

  const data: Record<string, unknown> = {
    header: {
      codec: file.codec,
      metadata: file.metadata,
      fields: fields.map((field) => ({
        name: field.name,
        id: field.id,
        type: field.type,
        optional: field.optional
      }))
    }
  };

  if (isList) {
    const manifests = file.records.map((record) => {
      const entry = asRecord(record) ?? {};
      const partitions = (Array.isArray(entry.partitions) ? entry.partitions : []).map((partition) => {
        const item = asRecord(partition) ?? {};
        return {
          containsNull: item.contains_null === true,
          containsNaN: item.contains_nan === true,
          lowerBound: item.lower_bound instanceof Uint8Array ? bytesToText(item.lower_bound) : null,
          upperBound: item.upper_bound instanceof Uint8Array ? bytesToText(item.upper_bound) : null
        };
      });
      const content = numberOf(entry.content) ?? 0;
      return {
        path: textOf(entry.manifest_path),
        length: numberOf(entry.manifest_length),
        specId: numberOf(entry.partition_spec_id),
        content,
        contentName: MANIFEST_CONTENT[content]?.name ?? `content ${content}`,
        sequenceNumber: numberOf(entry.sequence_number),
        minSequenceNumber: numberOf(entry.min_sequence_number),
        addedSnapshotId: idOf(entry.added_snapshot_id),
        addedFiles: numberOf(entry.added_files_count),
        existingFiles: numberOf(entry.existing_files_count),
        deletedFiles: numberOf(entry.deleted_files_count),
        addedRows: numberOf(entry.added_rows_count),
        existingRows: numberOf(entry.existing_rows_count),
        deletedRows: numberOf(entry.deleted_rows_count),
        partitions,
        keyMetadata: entry.key_metadata instanceof Uint8Array ? bytesToText(entry.key_metadata) : null
      };
    });
    data.manifests = manifests;

    const added = manifests.reduce((total, manifest) => total + (manifest.addedFiles ?? 0), 0);
    const existing = manifests.reduce((total, manifest) => total + (manifest.existingFiles ?? 0), 0);
    const deleted = manifests.reduce((total, manifest) => total + (manifest.deletedFiles ?? 0), 0);
    summary.manifests = manifests.length;
    summary.addedFiles = added;
    summary.existingFiles = existing;
    summary.deletedFiles = deleted;

    if (added > 0) {
      findings.push(
        finding(
          "ok",
          "The snapshot adds files",
          `The list names ${manifests.length} manifests, among them ${added} files that the snapshot adds.`
        )
      );
    }
    if (existing > 0) {
      findings.push(
        finding(
          "info",
          "The snapshot keeps the files of before",
          `${existing} files were already in the table before this snapshot.`
        )
      );
    }
    if (deleted > 0) {
      findings.push(
        finding(
          "warning",
          "The snapshot removes files",
          `${deleted} files are marked as deleted; a reader that follows the snapshot must not read them.`
        )
      );
    }
    const withBounds = manifests.filter((manifest) => manifest.partitions.length > 0);
    if (withBounds.length > 0) {
      findings.push(
        finding(
          "ok",
          "The manifests carry the bounds of the partitions",
          `${withBounds.length} manifests carry the limits of the partitions that they hold.`
        )
      );
    }
  } else {
    const entries = file.records.map((record) => {
      const entry = asRecord(record) ?? {};
      const dataFile = asRecord(entry.data_file) ?? {};
      const status = numberOf(entry.status) ?? 0;
      return {
        status,
        statusName: MANIFEST_STATUS[status]?.name ?? `status ${status}`,
        snapshotId: idOf(entry.snapshot_id),
        sequenceNumber: numberOf(entry.sequence_number),
        fileSequenceNumber: numberOf(entry.file_sequence_number),
        path: textOf(dataFile.file_path),
        format: textOf(dataFile.file_format),
        content: numberOf(dataFile.content),
        partition: asRecord(dataFile.partition) ?? {},
        recordCount: numberOf(dataFile.record_count),
        fileSize: numberOf(dataFile.file_size_in_bytes),
        columnSizes: readPairs(dataFile.column_sizes),
        valueCounts: readPairs(dataFile.value_counts),
        nullValueCounts: readPairs(dataFile.null_value_counts),
        nanValueCounts: readPairs(dataFile.nan_value_counts),
        lowerBounds: readPairs(dataFile.lower_bounds),
        upperBounds: readPairs(dataFile.upper_bounds),
        splitOffsets: Array.isArray(dataFile.split_offsets)
          ? dataFile.split_offsets.map((value) => numberOf(value))
          : [],
        equalityIds: Array.isArray(dataFile.equality_ids)
          ? dataFile.equality_ids.map((value) => numberOf(value))
          : [],
        sortOrderId: numberOf(dataFile.sort_order_id)
      };
    });
    data.entries = entries;

    const added = entries.filter((entry) => entry.status === 1).length;
    const existing = entries.filter((entry) => entry.status === 0).length;
    const deleted = entries.filter((entry) => entry.status === 2).length;
    const rows = entries.reduce((total, entry) => total + (entry.recordCount ?? 0), 0);
    const size = entries.reduce((total, entry) => total + (entry.fileSize ?? 0), 0);
    summary.entries = entries.length;
    summary.added = added;
    summary.existing = existing;
    summary.deleted = deleted;
    summary.records = rows;
    summary.bytes = size;

    if (added > 0) {
      findings.push(
        finding(
          "ok",
          "The manifest adds files",
          `${added} files were added by the snapshot; they hold ${rows} records in ${size} bytes.`
        )
      );
    }
    if (deleted > 0) {
      findings.push(
        finding(
          "warning",
          "The manifest removes files",
          `${deleted} files are marked as deleted.`
        )
      );
    }
    if (existing > 0) {
      findings.push(
        finding("info", "The manifest keeps files of before", `${existing} files were already in the table.`)
      );
    }
    const withoutBounds = entries.filter(
      (entry) => Object.keys(entry.lowerBounds).length === 0 && entry.recordCount !== null
    );
    if (withoutBounds.length > 0) {
      findings.push(
        finding(
          "info",
          "Some files carry no bound",
          `${withoutBounds.length} files declare no limit for their columns; a reader cannot prune them by the bounds.`
        )
      );
    }
  }

  return { summary, findings, data };
}

/** The fields of a schema of Avro, with their identifiers. */
function schemaFields(schema: AvroSchema): { name: string; id: number | null; type: string; optional: boolean }[] {
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) return [];
  const record = schema as { fields?: { name: string; type: AvroSchema; "field-id"?: number; field_id?: number }[] };
  return (record.fields ?? []).map((field) => ({
    name: field.name,
    // Iceberg writes the identifier of a field under the name "field-id".
    id: typeof field["field-id"] === "number" ? field["field-id"] : typeof field.field_id === "number" ? field.field_id : null,
    type: avroTypeName(field.type),
    optional: isOptional(field.type)
  }));
}

/** Tells whether a type of Avro can hold null. */
function isOptional(schema: AvroSchema): boolean {
  if (Array.isArray(schema)) return schema.some((branch) => branch === "null");
  if (typeof schema === "object" && !Array.isArray(schema.type)) {
    return Array.isArray(schema.type) && schema.type.includes("null");
  }
  return false;
}

/** Reads the pairs of a map of Iceberg, which Avro writes as a list of records. */
function readPairs(value: unknown): Record<string, unknown> {
  if (!Array.isArray(value)) return {};
  const pairs: Record<string, unknown> = {};
  for (const item of value) {
    const pair = asRecord(item);
    if (!pair) continue;
    const key = pair.key;
    const entry = pair.value;
    pairs[String(key)] =
      entry instanceof Uint8Array
        ? Array.from(entry, (value) => value.toString(16).padStart(2, "0")).join("")
        : toPlain(entry as AvroValue);
  }
  return pairs;
}

/**
 * Reads the actions of the log of Delta Lake and groups them into commits.
 *
 * The log writes one action per line, and a commit ends with the action
 * `commitInfo`, which carries the moment of the commit and what it did.
 * Several commits can follow one another in the same text, and the reader
 * closes a commit as soon as it reads its `commitInfo`.
 */
function splitDeltaCommits(text: string): Record<string, unknown>[][] {
  const commits: Record<string, unknown>[][] = [];
  const trimmed = text.trim();
  if (!trimmed) return commits;

  const actions: Record<string, unknown>[] = [];
  const single = tryParse(trimmed);
  if (single) {
    const items = Array.isArray(single) ? single : [single];
    for (const item of items) {
      const record = asRecord(item);
      if (!record) throw new InspectionError("An action of the log of Delta Lake is not a JSON object.");
      actions.push(record);
    }
  } else {
    for (const line of trimmed.split(/\r?\n/u)) {
      const value = line.trim();
      if (!value) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(value);
      } catch (cause) {
        throw new InspectionError(
          `A line of the log of Delta Lake is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`
        );
      }
      const record = asRecord(parsed);
      if (!record) throw new InspectionError("A line of the log of Delta Lake is not a JSON object.");
      actions.push(record);
    }
  }

  let current: Record<string, unknown>[] = [];
  for (const action of actions) {
    current.push(action);
    if ("commitInfo" in action) {
      commits.push(current);
      current = [];
    }
  }
  if (current.length > 0) commits.push(current);
  return commits;
}

/**
 * Reads the commits of Delta Lake.
 *
 * @param text - The JSON of one commit, or of several commits, one per line.
 * @returns The summary, the findings, and the details of the commits.
 */
export function inspectDelta(text: string): InspectionResult {
  const records = splitDeltaCommits(text);
  if (records.length === 0) throw new InspectionError("The log of Delta Lake holds no commit.");

  const findings: Finding[] = [];
  const commits = records.map((actions, index) => {
    const record: Record<string, unknown> = {};
    for (const action of actions) {
      for (const [key, value] of Object.entries(action)) {
        if (key === "add" || key === "remove") {
          const list = Array.isArray(record[key]) ? (record[key] as unknown[]) : [];
          list.push(value);
          record[key] = list;
        } else {
          record[key] = value;
        }
      }
    }
    const commitInfo = asRecord(record.commitInfo) ?? {};
    const protocol = asRecord(record.protocol);
    const metadata = asRecord(record.metaData);
    const added = Array.isArray(record.add) ? (record.add as unknown[]) : [];
    const removed = Array.isArray(record.remove) ? (record.remove as unknown[]) : [];
    const operation = textOf(commitInfo.operation);
    const schema = metadata ? readDeltaSchema(textOf(metadata.schemaString) ?? "") : null;
    return {
      version: index,
      timestamp: numberOf(commitInfo.timestamp),
      operation,
      operationParameters: asRecord(commitInfo.operationParameters) ?? {},
      operationMetrics: asRecord(commitInfo.operationMetrics) ?? {},
      engine: textOf(commitInfo.engineInfo) ?? textOf(commitInfo.clientVersion),
      isBlindAppend: commitInfo.isBlindAppend === true,
      protocol: protocol
        ? {
            minReaderVersion: numberOf(protocol.minReaderVersion),
            minWriterVersion: numberOf(protocol.minWriterVersion)
          }
        : null,
      metadata: metadata
        ? {
            id: textOf(metadata.id),
            name: textOf(metadata.name),
            description: textOf(metadata.description),
            format: textOf(asRecord(metadata.format)?.provider),
            partitionColumns: Array.isArray(metadata.partitionColumns)
              ? metadata.partitionColumns.filter((column): column is string => typeof column === "string")
              : [],
            createdTime: numberOf(metadata.createdTime),
            configuration: asRecord(metadata.configuration) ?? {},
            schema
          }
        : null,
      added: added.map((entry) => readDeltaFile(entry, "add")),
      removed: removed.map((entry) => readDeltaFile(entry, "remove"))
    };
  });

  // The evolution of the schema: the fields that every commit adds or removes.
  const schemas = commits.map((commit) => commit.metadata?.schema ?? null);
  const firstSchema = schemas.find((schema) => schema !== null) ?? null;
  const lastSchema = [...schemas].reverse().find((schema) => schema !== null) ?? null;
  if (firstSchema && lastSchema && firstSchema !== lastSchema) {
    const before = new Map(firstSchema.map((field) => [field.name, field]));
    const after = new Map(lastSchema.map((field) => [field.name, field]));
    const addedFields = lastSchema.filter((field) => !before.has(field.name));
    const removedFields = firstSchema.filter((field) => !after.has(field.name));
    findings.push(
      finding(
        "info",
        "The schema of the table changed",
        addedFields.length > 0
          ? `The commits add the fields ${addedFields.map((field) => field.name).join(", ")}.`
          : `The commits remove the fields ${removedFields.map((field) => field.name).join(", ")}.`
      )
    );
  }

  const filesAdded = commits.reduce((total, commit) => total + commit.added.length, 0);
  const filesRemoved = commits.reduce((total, commit) => total + commit.removed.length, 0);
  const operations = Array.from(new Set(commits.map((commit) => commit.operation).filter((value): value is string => Boolean(value))));
  for (const operation of operations) {
    findings.push(
      finding(
        "info",
        `The commit declares the operation ${operation}`,
        DELTA_OPERATIONS[operation] ?? "the commit does not declare what it did."
      )
    );
  }
  const protocol = commits.find((commit) => commit.protocol)?.protocol ?? null;
  if (protocol) {
    findings.push(
      finding(
        "ok",
        "The protocol of the table is declared",
        `A reader needs the version ${protocol.minReaderVersion} and a writer needs the version ${protocol.minWriterVersion}.`
      )
    );
  }
  const partitions = commits.find((commit) => commit.metadata?.partitionColumns.length)?.metadata?.partitionColumns ?? [];
  if (partitions.length > 0) {
    findings.push(
      finding(
        "info",
        "The table is partitioned",
        `The table is partitioned by ${partitions.join(", ")}.`
      )
    );
  }
  if (filesRemoved > 0) {
    findings.push(
      finding(
        "warning",
        "The commits remove files",
        `${filesRemoved} files are marked as removed; a reader that follows the log must not read them.`
      )
    );
  }
  const withoutStats = commits.flatMap((commit) => commit.added).filter((file) => !file.stats);
  if (withoutStats.length > 0) {
    findings.push(
      finding(
        "info",
        "Some files carry no statistics",
        `${withoutStats.length} files declare no number of records; a reader cannot prune them by their bounds.`
      )
    );
  }

  return {
    summary: {
      format: "Delta Lake",
      kind: "the log of the commits",
      commits: commits.length,
      filesAdded,
      filesRemoved,
      operations,
      partitionColumns: partitions,
      schemaFields: lastSchema?.length ?? 0
    },
    findings,
    data: { commits }
  };
}

/** The fields of the schema of a table of Delta Lake. */
function readDeltaSchema(schemaString: string): { name: string; type: string; nullable: boolean }[] | null {
  if (!schemaString) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(schemaString);
  } catch {
    return null;
  }
  const record = asRecord(parsed);
  const fields = Array.isArray(record?.fields) ? record?.fields : [];
  return fields
    .map((field) => asRecord(field))
    .filter((field): field is Record<string, unknown> => field !== null)
    .map((field) => ({
      name: textOf(field.name) ?? "?",
      type: textOf(field.type) ?? "unknown",
      nullable: field.nullable !== false
    }));
}

/** Reads a file that a commit of Delta Lake adds or removes. */
function readDeltaFile(value: unknown, kind: "add" | "remove"): {
  path: string;
  partitionValues: Record<string, unknown>;
  size: number | null;
  modificationTime: number | null;
  deletionTimestamp: number | null;
  dataChange: boolean;
  stats: { records: number | null; min: Record<string, unknown>; max: Record<string, unknown>; nulls: Record<string, unknown> } | null;
} {
  const record = asRecord(value) ?? {};
  const rawStats = textOf(record.stats);
  let stats: ReturnType<typeof readDeltaFile>["stats"] = null;
  if (rawStats) {
    try {
      const parsed = asRecord(JSON.parse(rawStats));
      if (parsed) {
        stats = {
          records: numberOf(parsed.numRecords),
          min: asRecord(parsed.minValues) ?? {},
          max: asRecord(parsed.maxValues) ?? {},
          nulls: asRecord(parsed.nullCount) ?? {}
        };
      }
    } catch {
      stats = null;
    }
  }
  return {
    path: textOf(record.path) ?? "?",
    partitionValues: asRecord(record.partitionValues) ?? {},
    size: numberOf(record.size),
    modificationTime: numberOf(record.modificationTime),
    deletionTimestamp: numberOf(record.deletionTimestamp),
    dataChange: record.dataChange !== false,
    stats
  };
}
