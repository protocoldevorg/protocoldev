/**
 * Inspector of the images of OCI and of Docker.
 *
 * A developer who meets an image in the field holds four kinds of documents:
 *
 * - The index, which lists the images of the architectures with their
 *   platforms, and the attestations that the builder signed.
 * - The manifest, which names the configuration of the image and the layers
 *   that build its file system.
 * - The configuration, which holds the architecture, the environment, the
 *   command, the ports that the image opens, and the history of the layers.
 * - The layers themselves, the archives that hold the file system, with the
 *   files that they add and the whiteout files that they remove.
 *
 * The engine reads the four kinds, computes the digests that name them, and
 * checks that they agree with each other: the digest of the manifest against
 * the digest that the registry published, the layers of the manifest against
 * the identifiers of difference of the configuration, and the identifier of
 * difference of a layer against the digest of the archive.
 */

import { gzipSync, gunzipSync } from "fflate";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, finding, InspectionError, type Finding, type InspectionResult } from "./common";
import { parseBinaryInput } from "./bytes";

const MAX_INPUT = 16 * 1024 * 1024;

/** The types of the media of the specifications of OCI and of Docker. */
const MEDIA_TYPES: Record<string, string> = {
  "application/vnd.oci.image.index.v1+json": "Image index",
  "application/vnd.oci.image.manifest.v1+json": "Image manifest",
  "application/vnd.oci.image.config.v1+json": "Image configuration",
  "application/vnd.oci.image.layer.v1.tar": "Layer, uncompressed archive",
  "application/vnd.oci.image.layer.v1.tar+gzip": "Layer, archive compressed with gzip",
  "application/vnd.oci.image.layer.v1.tar+zstd": "Layer, archive compressed with zstd",
  "application/vnd.docker.distribution.manifest.list.v2+json": "Manifest list of Docker",
  "application/vnd.docker.distribution.manifest.v2+json": "Manifest of Docker",
  "application/vnd.docker.container.image.v1+json": "Configuration of Docker",
  "application/vnd.docker.image.rootfs.diff.tar.gzip": "Layer of Docker",
  "application/vnd.in-toto+json": "Attestation of the builder"
};

/** The types of the files of an archive of a layer. */
const TAR_TYPES: Record<string, string> = {
  "0": "File",
  "1": "Link",
  "2": "Symbolic link",
  "3": "Character device",
  "4": "Block device",
  "5": "Directory",
  "6": "FIFO",
  "7": "Contiguous file"
};

/** The modes of the permissions of a file of a layer. */
function describeMode(mode: number): string {
  const kind = mode & 0o170000;
  const permissions = (mode & 0o777).toString(8).padStart(3, "0");
  if (kind === 0o120000) return `Symbolic link (${permissions})`;
  if (kind === 0o040000) return `Directory (${permissions})`;
  if (kind === 0o100000) return `File (${permissions})`;
  return `Mode ${mode.toString(8)}`;
}

export type OciMode = "index" | "manifest" | "config" | "layer";

export interface OciInput {
  mode: OciMode;
  /** The document, or the archive of the layer, as JSON or as Base64. */
  payload: string;
  /** The digest that the registry published, to check the document against. */
  digest?: string;
  /** The identifier of difference that the configuration holds, for a layer. */
  diffId?: string;
}

export interface TarEntry {
  name: string;
  type: string;
  mode: string;
  size: number;
  uid: number;
  gid: number;
  modified?: string;
  link?: string;
  user?: string;
  group?: string;
  whiteout: boolean;
  opaque?: boolean;
}

export interface Descriptor {
  mediaType: string;
  mediaTypeName?: string;
  digest: string;
  size: number;
  platform?: { os?: string; architecture?: string; variant?: string; osVersion?: string; features?: string[] };
  annotations?: Record<string, string>;
  artifactType?: string;
}

export interface OciIndex {
  schemaVersion?: number;
  mediaType?: string;
  manifests: Descriptor[];
  annotations?: Record<string, string>;
  subject?: Descriptor;
  artifactType?: string;
}

export interface OciManifest {
  schemaVersion?: number;
  mediaType?: string;
  artifactType?: string;
  config?: Descriptor;
  layers: Descriptor[];
  annotations?: Record<string, string>;
  subject?: Descriptor;
}

export interface OciConfig {
  architecture?: string;
  os?: string;
  variant?: string;
  created?: string;
  author?: string;
  config?: {
    User?: string;
    ExposedPorts?: Record<string, unknown>;
    Env?: string[];
    Entrypoint?: string[];
    Cmd?: string[];
    Volumes?: Record<string, unknown>;
    WorkingDir?: string;
    Labels?: Record<string, string>;
    StopSignal?: string;
    ArgsEscaped?: boolean;
    Shell?: string[];
    Healthcheck?: { Test?: string[]; Interval?: number; Timeout?: number; Retries?: number; StartPeriod?: number };
    OnBuild?: string[];
  };
  rootfs?: { type?: string; diff_ids?: string[] };
  history?: Array<{ created?: string; created_by?: string; author?: string; comment?: string; empty_layer?: boolean }>;
  docker_version?: string;
}

/** Computes the digest of the bytes with the algorithm sha256. */
export function digestOf(bytes: Uint8Array): string {
  return `sha256:${bytesToHex(sha256(bytes))}`;
}

/** Reads the input as JSON or as an archive. */
function readPayload(payload: string): { json?: Record<string, unknown>; bytes?: Uint8Array } {
  const text = payload.trim();
  if (!text) throw new InspectionError("The payload is empty.");
  if (text.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (cause) {
      throw new InspectionError(`The payload is not valid JSON: ${cause instanceof Error ? cause.message : "parse error"}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new InspectionError("The payload must be a JSON object.");
    }
    return { json: parsed as Record<string, unknown> };
  }
  const input = parseBinaryInput(text, "auto");
  return { bytes: input.bytes };
}

/**
 * Parses an archive of a layer.
 *
 * The archive holds a header of 512 bytes for every entry, followed by the
 * content of the entry, which fills a whole number of blocks of 512 bytes.
 * The names of the entries may stand in the field of the prefix of the
 * header, when the name does not fit into the field of the name.
 */
export function parseTar(bytes: Uint8Array): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  const decoder = new TextDecoder();
  while (offset + 512 <= bytes.length) {
    const header = bytes.slice(offset, offset + 512);
    if (header.every((value) => value === 0)) break;
    const readString = (start: number, length: number): string => {
      const field = header.slice(start, start + length);
      const end = field.indexOf(0);
      return decoder.decode(field.slice(0, end < 0 ? field.length : end)).trim();
    };
    const readNumber = (start: number, length: number): number => {
      const value = readString(start, length);
      if (!value) return 0;
      const parsed = Number.parseInt(value, 8);
      return Number.isFinite(parsed) ? parsed : 0;
    };
    const name = readString(0, 100);
    const mode = readNumber(100, 8);
    const uid = readNumber(108, 8);
    const gid = readNumber(116, 8);
    const size = readNumber(124, 12);
    const modified = readString(136, 12);
    const checksum = readString(148, 8);
    const typeFlag = readString(156, 1) || "0";
    const link = readString(157, 100);
    const magic = readString(257, 6);
    const prefix = magic === "ustar" ? readString(345, 155) : "";
    const user = readString(265, 32);
    const group = readString(297, 32);
    const fullName = prefix ? `${prefix}/${name}` : name;
    const blocks = Math.ceil(size / 512);
    const contentStart = offset + 512;
    entries.push({
      name: fullName,
      type: TAR_TYPES[typeFlag] ?? `Type ${typeFlag}`,
      mode: describeMode(mode),
      size,
      uid,
      gid,
      ...(modified ? { modified } : {}),
      ...(link ? { link } : {}),
      ...(user ? { user } : {}),
      ...(group ? { group } : {}),
      whiteout: /(?:^|\/)\.wh\.[^/]+$/u.test(fullName),
      ...(/(?:^|\/)\.wh\.opq$/u.test(fullName) ? { opaque: true } : {})
    });
    void checksum;
    offset = contentStart + blocks * 512;
  }
  return entries;
}

/** Reads the descriptors of a list. */
function readDescriptors(value: unknown): Descriptor[] {
  if (!Array.isArray(value)) return [];
  const descriptors: Descriptor[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const record = item as Record<string, unknown>;
    const mediaType = String(record.mediaType ?? "");
    const platform = record.platform as Record<string, unknown> | undefined;
    descriptors.push({
      mediaType,
      ...(MEDIA_TYPES[mediaType] ? { mediaTypeName: MEDIA_TYPES[mediaType] } : {}),
      digest: String(record.digest ?? ""),
      size: Number(record.size ?? 0),
      ...(platform
        ? {
            platform: {
              ...(platform.os ? { os: String(platform.os) } : {}),
              ...(platform.architecture ? { architecture: String(platform.architecture) } : {}),
              ...(platform.variant ? { variant: String(platform.variant) } : {}),
              ...(platform.osVersion ? { osVersion: String(platform.osVersion) } : {}),
              ...(Array.isArray(platform.features) ? { features: platform.features.map(String) } : {})
            }
          }
        : {}),
      ...(record.annotations && typeof record.annotations === "object"
        ? { annotations: record.annotations as Record<string, string> }
        : {}),
      ...(record.artifactType ? { artifactType: String(record.artifactType) } : {})
    });
  }
  return descriptors;
}

/** Inspects an index of images. */
function inspectIndex(payload: Record<string, unknown>, digest?: string): InspectionResult {
  const findings: Finding[] = [];
  const manifests = readDescriptors(payload.manifests);
  const platforms = manifests.filter(
    (manifest) =>
      manifest.platform?.os &&
      manifest.platform.architecture &&
      manifest.platform.os !== "unknown" &&
      manifest.platform.architecture !== "unknown"
  );
  const attestations = manifests.filter(
    (manifest) =>
      manifest.annotations?.["vnd.docker.reference.type"] === "attestation-manifest" ||
      (manifest.platform?.os === "unknown" && manifest.platform?.architecture === "unknown")
  );
  const unknown = manifests.filter((manifest) => manifest.platform?.os === "unknown");

  for (const manifest of manifests) {
    if (!manifest.digest.startsWith("sha256:")) {
      findings.push(finding("warning", "A descriptor holds no digest of sha256", `The descriptor of ${manifest.digest || "no digest"} cannot be checked.`));
    }
    if (manifest.size === 0) {
      findings.push(finding("warning", "A descriptor announces no size", `The descriptor ${manifest.digest} holds no size, so the registry would refuse it.`));
    }
  }
  if (platforms.length) {
    findings.push(
      finding(
        "ok",
        "The index lists the platforms of the image",
        `The index holds ${platforms.length} image: ${platforms.map((manifest) => `${manifest.platform?.os}/${manifest.platform?.architecture}${manifest.platform?.variant ? `/${manifest.platform.variant}` : ""}`).join(", ")}.`
      )
    );
  }
  if (attestations.length) {
    findings.push(
      finding(
        "info",
        "The index holds the attestations of the builder",
        `${attestations.length} attestations describe how the image was built; they are signed separately and never run with the image.`
      )
    );
  }
  if (unknown.length && platforms.length) {
    findings.push(finding("info", "The index holds the manifests of the attestations", `${unknown.length} of the manifests describe no platform, because they hold the attestations.`));
  }

  const annotations = payload.annotations as Record<string, string> | undefined;
  const index: OciIndex = {
    ...(payload.schemaVersion !== undefined ? { schemaVersion: Number(payload.schemaVersion) } : {}),
    ...(payload.mediaType ? { mediaType: String(payload.mediaType) } : {}),
    manifests,
    ...(annotations ? { annotations } : {}),
    ...(payload.subject ? { subject: readDescriptors([payload.subject])[0] } : {}),
    ...(payload.artifactType ? { artifactType: String(payload.artifactType) } : {})
  };

  return {
    summary: {
      manifests: manifests.length,
      platforms: platforms.length,
      attestations: attestations.length,
      mediaType: index.mediaType ?? "unknown"
    },
    findings,
    data: { ...index, digest: digest ?? null }
  };
}

/** Inspects a manifest of an image. */
function inspectManifest(payload: Record<string, unknown>, digest?: string): InspectionResult {
  const findings: Finding[] = [];
  const config = readDescriptors([payload.config])[0];
  const layers = readDescriptors(payload.layers);
  const annotations = payload.annotations as Record<string, string> | undefined;

  if (!config) findings.push(finding("error", "The manifest names no configuration", "A manifest of an image must name the configuration of the image."));
  if (!layers.length) findings.push(finding("warning", "The manifest holds no layer", "The file system of the image is built from the layers of the manifest."));

  for (const layer of layers) {
    if (!layer.mediaType) findings.push(finding("warning", "A layer holds no type of media", `The layer ${layer.digest} cannot be pulled without its type.`));
    if (layer.mediaType.includes("zstd") && !layer.mediaType.includes("+zstd")) {
      findings.push(finding("info", "A layer uses a compression that the browser cannot read", `The layer ${layer.digest} holds the type ${layer.mediaType}.`));
    }
  }
  if (config && layers.length) {
    findings.push(
      finding(
        "ok",
        "The manifest names the configuration and the layers",
        `The configuration is ${config.digest} with ${config.size} bytes, and the image holds ${layers.length} layer with ${layers.reduce((total, layer) => total + layer.size, 0)} bytes.`
      )
    );
  }
  if (payload.subject) {
    findings.push(finding("info", "The manifest refers to another manifest", "The manifest is an attestation, and the subject is the manifest that it describes."));
  }

  const manifest: OciManifest = {
    ...(payload.schemaVersion !== undefined ? { schemaVersion: Number(payload.schemaVersion) } : {}),
    ...(payload.mediaType ? { mediaType: String(payload.mediaType) } : {}),
    ...(payload.artifactType ? { artifactType: String(payload.artifactType) } : {}),
    ...(config ? { config } : {}),
    layers,
    ...(annotations ? { annotations } : {}),
    ...(payload.subject ? { subject: readDescriptors([payload.subject])[0] } : {})
  };

  return {
    summary: {
      layers: layers.length,
      totalSize: layers.reduce((total, layer) => total + layer.size, 0),
      configDigest: config?.digest ?? "none",
      mediaType: manifest.mediaType ?? "unknown"
    },
    findings,
    data: { ...manifest, digest: digest ?? null }
  };
}

/** Inspects the configuration of an image. */
function inspectConfig(payload: Record<string, unknown>, digest?: string): InspectionResult {
  const findings: Finding[] = [];
  const config = (payload.config ?? {}) as NonNullable<OciConfig["config"]>;
  const rootfs = (payload.rootfs ?? {}) as NonNullable<OciConfig["rootfs"]>;
  const history = (payload.history ?? []) as NonNullable<OciConfig["history"]>;
  const exposedPorts = Object.keys(config.ExposedPorts ?? {});
  const volumes = Object.keys(config.Volumes ?? {});
  const labels = config.Labels ?? {};

  if (!payload.architecture || !payload.os) {
    findings.push(finding("warning", "The configuration names no platform", "The configuration of an image holds the operating system and the architecture of the image."));
  }
  for (const variable of config.Env ?? []) {
    const [name] = variable.split("=");
    if (/pass|secret|token|key|password|credential/iu.test(name)) {
      findings.push(finding("warning", "The environment of the image holds a value that looks like a secret", `The variable ${name} is stored in the image and is visible to every process that runs in it.`));
    }
  }
  for (const [name, value] of Object.entries(labels)) {
    if (/pass|secret|token|key|password|credential/iu.test(name)) {
      findings.push(finding("warning", "The labels of the image hold a value that looks like a secret", `The label ${name} is stored in the image and is visible to everyone who may pull it.`));
    }
    void value;
  }
  if (exposedPorts.length) {
    findings.push(finding("info", "The image opens the ports", `The configuration opens ${exposedPorts.join(", ")}. The port that the image opens does not open the port of the host.`));
  }
  if (volumes.length) {
    findings.push(finding("info", "The image declares the volumes", `The configuration declares ${volumes.join(", ")}.`));
  }
  const diffIds = rootfs.diff_ids ?? [];
  if (diffIds.length !== history.filter((entry) => !entry.empty_layer).length) {
    findings.push(
      finding(
        "warning",
        "The history and the identifiers of difference do not agree",
        `The history holds ${history.filter((entry) => !entry.empty_layer).length} layer that changed the file system, but the configuration names ${diffIds.length} identifiers of difference.`
      )
    );
  }
  const commands = history.map((entry) => entry.created_by ?? "").filter(Boolean);
  const layers = commands.filter((command) => !/^(?:ENV|CMD|ENTRYPOINT|WORKDIR|LABEL|USER|ARG|EXPOSE|VOLUME|HEALTHCHECK|STOPSIGNAL)/u.test(command));
  if (layers.length) {
    findings.push(finding("info", "The history names the steps of the build", `The file system was built in ${layers.length} step: ${layers.slice(0, 3).join("; ")}${layers.length > 3 ? "…" : ""}.`));
  }
  findings.push(
    finding(
      "ok",
      "The configuration was read",
      `The image runs on ${payload.os ?? "?"}/${payload.architecture ?? "?"} and holds ${diffIds.length} layer in its file system.`
    )
  );

  const image: OciConfig = {
    ...(payload.architecture ? { architecture: String(payload.architecture) } : {}),
    ...(payload.os ? { os: String(payload.os) } : {}),
    ...(payload.variant ? { variant: String(payload.variant) } : {}),
    ...(payload.created ? { created: String(payload.created) } : {}),
    ...(payload.author ? { author: String(payload.author) } : {}),
    ...(config && Object.keys(config).length ? { config } : {}),
    ...(rootfs && Object.keys(rootfs).length ? { rootfs } : {}),
    ...(history.length ? { history } : {})
  };

  return {
    summary: {
      architecture: image.architecture ?? "unknown",
      os: image.os ?? "unknown",
      diffIds: diffIds.length,
      history: history.length,
      exposedPorts: exposedPorts.length,
      digest: digest ?? null
    },
    findings,
    data: { ...image, digest: digest ?? null }
  };
}

/** Inspects a layer of an image. */
function inspectLayer(bytes: Uint8Array, options: { digest?: string; diffId?: string }): InspectionResult {
  const findings: Finding[] = [];
  const compressedDigest = digestOf(bytes);
  let archive = bytes;
  let compressed = false;
  if (bytes.length > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    compressed = true;
    try {
      archive = gunzipSync(bytes);
    } catch (cause) {
      throw new InspectionError(`The layer could not be unpacked: ${cause instanceof Error ? cause.message : "the archive is damaged"}`);
    }
  }
  const diffId = digestOf(archive);
  const entries = parseTar(archive);
  const files = entries.filter((entry) => entry.type === "File");
  const directories = entries.filter((entry) => entry.type === "Directory");
  const whiteouts = entries.filter((entry) => entry.whiteout);
  const totalSize = files.reduce((total, entry) => total + entry.size, 0);

  if (!entries.length) {
    findings.push(finding("info", "The layer holds no file", "The archive of the layer is empty; a layer of that kind only changes the configuration of the image."));
  }
  if (whiteouts.length) {
    findings.push(
      finding(
        "info",
        "The layer removes files of the layer below",
        `${whiteouts.length} whiteout file: ${whiteouts.map((entry) => entry.name).slice(0, 5).join(", ")}.`
      )
    );
  }
  const executable = files.filter((entry) => entry.mode.startsWith("File (7"));
  if (executable.length) {
    findings.push(finding("info", "The layer holds files that may be run", `${executable.length} file carry the permission of execution, for example ${executable[0].name}.`));
  }
  if (options.diffId) {
    if (options.diffId === diffId) {
      findings.push(finding("ok", "The identifier of difference of the layer is correct", `The archive of the layer has the identifier ${diffId}.`));
    } else {
      findings.push(
        finding(
          "error",
          "The identifier of difference of the layer does not match",
          `The configuration names ${options.diffId}, but the archive of the layer has the identifier ${diffId}.`
        )
      );
    }
  }
  if (options.digest) {
    if (options.digest === compressedDigest) {
      findings.push(finding("ok", "The digest of the layer is correct", `The blob of the layer has the digest ${compressedDigest}.`));
    } else {
      findings.push(
        finding(
          "error",
          "The digest of the layer does not match",
          `The manifest names ${options.digest}, but the blob has the digest ${compressedDigest}.`
        )
      );
    }
  }
  findings.push(
    finding(
      "ok",
      "The layer was read",
      `The archive holds ${entries.length} entr${entries.length === 1 ? "y" : "ies"}: ${files.length} file and ${directories.length} director${directories.length === 1 ? "y" : "ies"}, with ${totalSize} bytes of content.`
    )
  );

  return {
    summary: {
      entries: entries.length,
      files: files.length,
      directories: directories.length,
      whiteouts: whiteouts.length,
      compressed,
      compressedSize: bytes.length,
      uncompressedSize: archive.length,
      digest: compressedDigest,
      diffId
    },
    findings,
    data: { entries, digest: compressedDigest, diffId, compressed }
  };
}

/**
 * Inspects the input according to the mode.
 */
export function inspectOci(input: OciInput): InspectionResult {
  if (input.mode === "layer") {
    const payload = readPayload(input.payload);
    if (!payload.bytes) throw new InspectionError("The payload of a layer must hold the bytes of the archive.");
    return inspectLayer(payload.bytes, {
      ...(input.digest ? { digest: input.digest } : {}),
      ...(input.diffId ? { diffId: input.diffId } : {})
    });
  }

  const payload = readPayload(input.payload);
  if (!payload.json) throw new InspectionError("The payload must hold a JSON document.");
  const findings: Finding[] = [];

  // The digest of the document is computed over the bytes that the registry
  // served, so the text of the payload is used as it was given.
  const bytes = new TextEncoder().encode(input.payload.trim());
  const computed = digestOf(bytes);
  if (input.digest) {
    if (input.digest === computed) {
      findings.push(finding("ok", "The digest of the document is correct", `The document has the digest ${computed}.`));
    } else {
      findings.push(
        finding(
          "error",
          "The digest of the document does not match",
          `The registry names ${input.digest}, but the document that was pasted has the digest ${computed}. A document that was reformatted before it was pasted does not keep its digest.`
        )
      );
    }
  }

  const mediaType = String(payload.json.mediaType ?? "");
  const result =
    input.mode === "index"
      ? inspectIndex(payload.json, input.digest)
      : input.mode === "manifest"
        ? inspectManifest(payload.json, input.digest)
        : inspectConfig(payload.json, input.digest);

  const merged: Finding[] = [...findings, ...result.findings];
  if (input.mode === "manifest" && !mediaType) {
    merged.push(finding("info", "The manifest names no type of media", "The manifest was read, but the type of the media tells the registry how to store it."));
  }
  return { ...result, findings: merged };
}
