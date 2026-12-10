/**
 * Inspector of the files of the format of ISO base media, the format that
 * carries the video and the audio of the web.
 *
 * A file of MP4, of CMAF, or of the segments of DASH is a tree of boxes: a
 * box holds its size, its type, and its content, and the content of a box
 * holds other boxes. A streaming engineer who receives a segment that the
 * player refuses has to answer three questions: which brands the file
 * declares, which tracks it holds, and what the fragments of the file carry.
 *
 * The engine reads the tree of the boxes, names every box with the meaning
 * that the standard gives it, rebuilds the tracks of the movie with their
 * codecs and their durations, summarizes the fragments with their sequence
 * numbers, and points at the box that carries the manifest of C2PA.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type IsoBmffMode = "auto" | "tree" | "tracks";

export interface IsoBmffInput {
  mode: IsoBmffMode;
  /** The file, as Base64, as hexadecimal, or as Base64url. */
  file: string;
}

/** The names of the boxes of ISO base media that a developer looks for. */
const BOX_NAMES: Record<string, string> = {
  ftyp: "the brands of the file",
  styp: "the brands of the segment",
  moov: "the movie: the tracks and the metadata",
  mdat: "the media data",
  moof: "the movie fragment",
  mfhd: "the header of the fragment",
  traf: "the track fragment",
  tfhd: "the header of the track fragment",
  tfdt: "the time of the first sample of the fragment",
  trun: "the samples of the fragment",
  sidx: "the index of the segment",
  ssix: "the index of the subsegments",
  mfra: "the index of the fragments of the file",
  free: "space that is not used",
  skip: "space that is not used",
  wide: "space that keeps the alignment",
  uuid: "a box with an identifier",
  pssh: "the header of the protection of the system",
  moofmeta: "the metadata of the fragment",
  sinf: "the information of the protection of the system",
  schi: "the information of the protection of the system",
  tenc: "the information of the encryption of the track",
  mvex: "the metadata of the video of the file",
  mehd: "the header of the metadata of the video",
  trex: "the values that every fragment of the track takes by default",
  mvhd: "the header of the movie",
  tkhd: "the header of the track",
  mdhd: "the header of the media",
  hdlr: "the kind of the media",
  stbl: "the table of the samples",
  stsd: "the description of the samples",
  avc1: "a track of video of H.264",
  avc3: "a track of video of H.264",
  hvc1: "a track of video of HEVC",
  hev1: "a track of video of HEVC",
  vp09: "a track of video of VP9",
  av01: "a track of video of AV1",
  mp4a: "a track of audio of MPEG-4",
  "ac-3": "a track of audio of AC-3",
  "ec-3": "a track of audio of E-AC-3",
  opus: "a track of audio of Opus",
  stpp: "a track of subtitles",
  "wvtt": "a track of subtitles of WebVTT"
};

/** The UUID of the box that carries the manifest of C2PA. */
const C2PA_UUID = "d8fec3d61b0e483c92975828877ec481";

/** A node of the tree of the boxes. */
export interface IsoBmffNode {
  type: string;
  name: string;
  size: number;
  offset: number;
  headerSize: number;
  children: IsoBmffNode[];
}

/** The boxes that hold other boxes. */
const CONTAINERS = new Set([
  "moov",
  "trak",
  "mdia",
  "minf",
  "stbl",
  "mvex",
  "moof",
  "traf",
  "mfra",
  "edts",
  "dinf",
  "udta",
  "sinf",
  "schi",
  "moofmeta"
]);

/** Reads a number of 32 bits, in the order of the network. */
function readUint32(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) * 0x1000000 +
      ((bytes[offset + 1] ?? 0) << 16) +
      ((bytes[offset + 2] ?? 0) << 8) +
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

/** Reads a number of 16 bits, in the order of the network. */
function readUint16(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
}

/** Reads a number of 64 bits, in the order of the network. */
function readUint64(bytes: Uint8Array, offset: number): number {
  const high = readUint32(bytes, offset);
  const low = readUint32(bytes, offset + 4);
  return high * 0x100000000 + low;
}

/** Reads the text of four bytes. */
function fourcc(bytes: Uint8Array, offset: number): string {
  let text = "";
  for (let index = 0; index < 4; index += 1) {
    const code = bytes[offset + index] ?? 0;
    text += code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : "";
  }
  return text;
}

/** Reads the tree of the boxes, with the offsets that the file carries. */
export function parseIsoBmff(bytes: Uint8Array, base = 0): IsoBmffNode[] {
  const nodes: IsoBmffNode[] = [];
  let offset = 0;
  while (offset + 8 <= bytes.length) {
    let size = readUint32(bytes, offset);
    const type = fourcc(bytes, offset + 4);
    let headerSize = 8;
    if (size === 1) {
      // The size of 64 bits follows the type.
      size = readUint64(bytes, offset + 8);
      headerSize = 16;
    } else if (size === 0) {
      // The box goes to the end of the file.
      size = bytes.length - offset;
    }
    if (size < headerSize || offset + size > bytes.length) {
      throw new InspectionError(
        `The box of type ${type || "?"} at the offset ${offset} declares a size of ${size} bytes, which does not fit in the file.`
      );
    }
    const node: IsoBmffNode = {
      type,
      name: BOX_NAMES[type] ?? "a box",
      size,
      offset: base + offset,
      headerSize,
      children: []
    };
    if (CONTAINERS.has(type)) {
      node.children = parseIsoBmff(
        bytes.slice(offset + headerSize, offset + size),
        base + offset + headerSize
      );
    }
    nodes.push(node);
    offset += size;
  }
  return nodes;
}

/** Finds the boxes of a type in a tree. */
function findNodes(nodes: IsoBmffNode[], type: string): IsoBmffNode[] {
  const found: IsoBmffNode[] = [];
  for (const node of nodes) {
    if (node.type === type) found.push(node);
    found.push(...findNodes(node.children, type));
  }
  return found;
}

/** Finds the first box of a type in a tree. */
function findNode(nodes: IsoBmffNode[], type: string): IsoBmffNode | undefined {
  return findNodes(nodes, type)[0];
}

/** The duration of the movie, in the scale of the header. */
function readMovieHeader(node: IsoBmffNode | undefined, bytes: Uint8Array): {
  timescale?: number;
  duration?: number;
} {
  if (!node) return {};
  // The header of the movie holds the version, the creation, the scale of the
  // times, and the duration, after the flags.
  const version = bytes[node.offset + node.headerSize] ?? 0;
  const base = node.offset + node.headerSize + (version === 1 ? 20 : 12);
  const timescale = readUint32(bytes, base);
  const duration = version === 1 ? readUint64(bytes, base + 4) : readUint32(bytes, base + 4);
  return { timescale, duration };
}

/** Describes a track of the movie. */
function readTrack(node: IsoBmffNode, bytes: Uint8Array): Record<string, unknown> {
  const header = findNode(node.children, "tkhd");
  const media = findNode(node.children, "mdia");
  const mediaHeader = findNode(media?.children ?? [], "mdhd");
  const handler = findNode(media?.children ?? [], "hdlr");
  const sampleDescription = findNode(findNode(media?.children ?? [], "stbl")?.children ?? [], "stsd");
  const track: Record<string, unknown> = { type: node.type };
  if (header) {
    const version = bytes[header.offset + header.headerSize] ?? 0;
    const base = header.offset + header.headerSize + 4 + (version === 1 ? 16 : 8);
    track.id = readUint32(bytes, base);
    track.duration = version === 1 ? readUint64(bytes, base + 12) : readUint32(bytes, base + 8);
    // The width and the height are the last eight bytes of the header of the
    // track, in the fixed point of 16 bits.
    const end = header.offset + header.size;
    track.width = readUint32(bytes, end - 8) / 65536;
    track.height = readUint32(bytes, end - 4) / 65536;
  }
  if (mediaHeader) {
    const version = bytes[mediaHeader.offset + mediaHeader.headerSize] ?? 0;
    const base = mediaHeader.offset + mediaHeader.headerSize + 4 + (version === 1 ? 16 : 8);
    track.timescale = readUint32(bytes, base);
    track.mediaDuration = version === 1 ? readUint64(bytes, base + 4) : readUint32(bytes, base + 4);
  }
  if (handler) {
    const base = handler.offset + handler.headerSize + 8;
    track.handler = fourcc(bytes, base);
  }
  if (sampleDescription) {
    const base = sampleDescription.offset + sampleDescription.headerSize + 8;
    track.codec = fourcc(bytes, base + 4);
  }
  return track;
}

/** Reads the bytes of a payload, whether it is hexadecimal or Base64. */
function decodeBinary(raw: string): Uint8Array {
  const compact = raw.replace(/\s+/gu, "");
  if (/^(?:[0-9a-f]{2})+$/iu.test(compact)) {
    const bytes = new Uint8Array(compact.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(compact.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }
  const normalized = compact.replace(/-/gu, "+").replace(/_/gu, "/");
  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  } catch {
    throw new InspectionError("The payload is neither hexadecimal nor Base64.");
  }
}

/** Reads a file of ISO base media. */
export function inspectIsoBmff(input: IsoBmffInput): InspectionResult {
  const raw = (input.file ?? "").trim();
  if (!raw) throw new InspectionError("Choose a file of MP4, of CMAF, or of DASH.");
  const bytes = decodeBinary(raw);
  if (!bytes.length) throw new InspectionError("The payload holds no file.");
  if (bytes.length < 8) throw new InspectionError("The file is too short to hold a box.");

  const findings: Finding[] = [];
  const tree = parseIsoBmff(bytes);
  if (!tree.length) throw new InspectionError("The file holds no box.");

  const type = findNode(tree, "ftyp") ?? findNode(tree, "styp");
  const brands: string[] = [];
  let compatible: string[] = [];
  if (type) {
    const base = type.offset + type.headerSize;
    brands.push(fourcc(bytes, base));
    for (let offset = base + 8; offset + 4 <= type.offset + type.size; offset += 4) {
      compatible.push(fourcc(bytes, offset));
    }
  }

  const movie = findNode(tree, "moov");
  const movieHeader = readMovieHeader(findNode(movie?.children ?? [], "mvhd"), bytes);
  const tracks = (movie ? findNodes(movie.children, "trak") : []).map((track) => readTrack(track, bytes));
  const fragments = findNodes(tree, "moof");
  const segmentIndexes = findNodes(tree, "sidx");

  // The box of the manifest of C2PA.
  const c2paBoxes = findNodes(tree, "uuid").filter((node) => {
    const start = node.offset + node.headerSize;
    const uuid = [...bytes.slice(start, start + 16)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    return uuid === C2PA_UUID;
  });

  // The protection of the system.
  const protections = findNodes(tree, "pssh").map((node) => {
    const base = node.offset + node.headerSize;
    const version = bytes[base] ?? 0;
    const systemId = [...bytes.slice(base + 4, base + 20)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const size = readUint32(bytes, base + 20);
    const data = bytes.slice(base + 24, base + 24 + size);
    return { systemId, size, version, data: [...data] };
  });

  if (!type) {
    findings.push(
      finding(
        "warning",
        "The file declares no brand",
        "Neither the box of the brands of the file, nor the box of the brands of a segment is there."
      )
    );
  }
  if (!movie && !fragments.length) {
    findings.push(
      finding(
        "warning",
        "The file holds neither a movie nor a fragment",
        "The file carries no metadata of a movie, and no fragment either."
      )
    );
  }
  if (protections.length) {
    findings.push(
      finding(
        "info",
        "The file carries the header of a protection of the system",
        protections
          .map((protection) => `The system ${protection.systemId} carries ${protection.size} bytes.`)
          .join(" ")
      )
    );
  }
  if (c2paBoxes.length) {
    findings.push(
      finding(
        "ok",
        "The file carries a manifest of C2PA",
        `The box of the manifest holds ${c2paBoxes[0]?.size} bytes.`
      )
    );
  }
  findings.push(
    finding(
      "ok",
      "The file was read",
      `The file holds ${tree.length} box(es) at the top level, ${tracks.length} track(s), and ${fragments.length} fragment(s).`
    )
  );

  const summary = {
    format: fragments.length ? "a fragmented file" : movie ? "a file with a movie" : "a segment",
    brands: brands.join(", ") || "none",
    compatibleBrands: compatible.join(", ") || "none",
    tracks: tracks.length,
    fragments: fragments.length,
    segmentIndexes: segmentIndexes.length,
    timescale: movieHeader.timescale ?? 0,
    duration: movieHeader.duration ?? 0,
    c2pa: c2paBoxes.length > 0,
    protections: protections.length,
    bytes: bytes.length
  };

  const data = {
    tree: tree.map((node) => describeNode(node)),
    tracks,
    fragments: fragments.map((fragment) => {
      const header = findNode(fragment.children, "mfhd");
      const sequence = header ? readUint32(bytes, header.offset + header.headerSize + 4) : undefined;
      const trackFragments = findNodes(fragment.children, "traf").map((trackFragment) => {
        const trackHeader = findNode(trackFragment.children, "tfhd");
        const trackId = trackHeader ? readUint32(bytes, trackHeader.offset + trackHeader.headerSize + 4) : undefined;
        const runs = findNodes(trackFragment.children, "trun");
        return {
          trackId,
          runs: runs.length,
          samples: runs.reduce((total, run) => total + readUint32(bytes, run.offset + run.headerSize + 4), 0)
        };
      });
      return { sequence, trackFragments };
    }),
    protections
  };

  return { summary, findings, data };
}

/** Describes a box of the tree, for the result. */
function describeNode(node: IsoBmffNode): Record<string, unknown> {
  return {
    type: node.type,
    name: node.name,
    size: node.size,
    offset: node.offset,
    children: node.children.map((child) => describeNode(child))
  };
}
