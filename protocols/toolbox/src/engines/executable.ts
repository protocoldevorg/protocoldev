/**
 * Inspector of the executables of the three systems of the desktop.
 *
 * An executable of Linux, of Windows, or of macOS tells a developer what it
 * holds and what it needs: the architecture that it was built for, the
 * sections that it carries, the libraries that it links to, the symbols that
 * it exports, the place where the system starts it, and whether it was
 * signed. A file that comes from somewhere else, or that a build produced
 * for another architecture, is a common accident, and reading its headers by
 * hand is a waste of an afternoon.
 *
 * The engine reads the headers of the three formats, names the sections and
 * the segments, lists the libraries and the imports, and points at the
 * things that a developer looks for: the architecture, the entry point, the
 * build identifier, the symbols, the signature, and the stack that the
 * binary asks for.
 */

import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type ExecutableMode = "auto" | "elf" | "pe" | "macho";

export interface ExecutableInput {
  mode: ExecutableMode;
  /** The executable, as Base64, as hexadecimal, or as Base64url. */
  file: string;
}

/** The architectures of the standard of ELF, of PE, and of Mach-O. */
const ELF_MACHINES: Record<number, string> = {
  0: "None",
  2: "SPARC",
  3: "x86",
  8: "MIPS",
  20: "PowerPC",
  21: "PowerPC 64 bits",
  22: "S390",
  40: "ARM",
  42: "SuperH",
  43: "SPARC version 9",
  50: "IA-64",
  62: "x86-64",
  183: "AArch64",
  243: "RISC-V"
};

const PE_MACHINES: Record<number, string> = {
  0x014c: "x86",
  0x0166: "MIPS R4000",
  0x01a2: "Hitachi SH3",
  0x01c0: "ARM",
  0x01c4: "ARMv7 Thumb",
  0x0200: "IA-64",
  0x8664: "x86-64",
  0xaa64: "AArch64"
};

const MACHO_CPUS: Record<number, string> = {
  7: "x86",
  12: "ARM",
  0x01000007: "x86-64",
  0x0100000c: "ARM64"
};

/** The types of the sections of ELF. */
const ELF_SECTION_TYPES: Record<number, string> = {
  0: "NULL",
  1: "PROGBITS",
  2: "SYMTAB",
  3: "STRTAB",
  4: "RELA",
  5: "HASH",
  6: "DYNAMIC",
  7: "NOTE",
  8: "NOBITS",
  9: "REL",
  10: "SHLIB",
  11: "DYNSYM",
  14: "INIT_ARRAY",
  15: "FINI_ARRAY",
  16: "PREINIT_ARRAY",
  17: "GROUP",
  18: "SYMTAB_SHNDX"
};

/** The types of the segments of ELF. */
const ELF_SEGMENT_TYPES: Record<number, string> = {
  0: "NULL",
  1: "LOAD",
  2: "DYNAMIC",
  3: "INTERP",
  4: "NOTE",
  5: "SHLIB",
  6: "PHDR",
  7: "TLS",
  0x6474e550: "GNU_EH_FRAME",
  0x6474e551: "GNU_STACK",
  0x6474e552: "GNU_RELRO",
  0x6474e553: "GNU_PROPERTY"
};

/** The flags of the segments of ELF. */
const ELF_SEGMENT_FLAGS: Record<number, string> = {
  1: "X",
  2: "W",
  4: "R"
};

/** The tags of the dynamic section of ELF. */
const ELF_DYNAMIC_TAGS: Record<number, string> = {
  0: "NULL",
  1: "NEEDED",
  2: "PLTRELSZ",
  3: "PLTGOT",
  4: "HASH",
  5: "STRTAB",
  6: "SYMTAB",
  7: "RELA",
  8: "RELASZ",
  10: "STRSZ",
  11: "SYMENT",
  12: "INIT",
  13: "FINI",
  14: "SONAME",
  15: "RPATH",
  20: "PLTREL",
  21: "DEBUG",
  23: "JMPREL",
  25: "INIT_ARRAY",
  26: "FINI_ARRAY",
  27: "INIT_ARRAYSZ",
  28: "FINI_ARRAYSZ",
  29: "RUNPATH",
  30: "FLAGS",
  0x6ffffef5: "GNU_HASH",
  0x6ffffff0: "VERSYM",
  0x6ffffffc: "VERDEF",
  0x6ffffffe: "VERNEED",
  0x6fffffff: "VERNEEDNUM"
};

/** The types of the files of PE. */
const PE_SUBSYSTEMS: Record<number, string> = {
  0: "Unknown",
  1: "Native",
  2: "Windows GUI",
  3: "Windows console",
  5: "OS/2 console",
  7: "POSIX console",
  9: "Windows CE GUI",
  10: "EFI application",
  14: "Xbox"
};

/** The characteristics of the headers of PE. */
const PE_CHARACTERISTICS: Record<number, string> = {
  0x0001: "RELOCS_STRIPPED",
  0x0002: "EXECUTABLE_IMAGE",
  0x0004: "LINE_NUMS_STRIPPED",
  0x0008: "LOCAL_SYMS_STRIPPED",
  0x0020: "LARGE_ADDRESS_AWARE",
  0x0100: "32BIT_MACHINE",
  0x0200: "DEBUG_STRIPPED",
  0x2000: "DLL"
};

/** The characteristics of the sections of PE. */
const PE_SECTION_FLAGS: Record<number, string> = {
  0x00000020: "CODE",
  0x00000040: "INITIALIZED_DATA",
  0x00000080: "UNINITIALIZED_DATA",
  0x02000000: "DISCARDABLE",
  0x04000000: "NOT_CACHED",
  0x08000000: "NOT_PAGED",
  0x10000000: "SHARED",
  0x20000000: "EXECUTE",
  0x40000000: "READ",
  0x80000000: "WRITE"
};

/** The commands of Mach-O. */
const MACHO_COMMANDS: Record<number, string> = {
  0x1: "LC_SEGMENT",
  0x2: "LC_SYMTAB",
  0x4: "LC_THREAD",
  0x5: "LC_UNIXTHREAD",
  0xb: "LC_DYSYMTAB",
  0xc: "LC_LOAD_DYLIB",
  0xd: "LC_ID_DYLIB",
  0xe: "LC_LOAD_DYLINKER",
  0x19: "LC_SEGMENT_64",
  0x1b: "LC_UUID",
  0x1d: "LC_CODE_SIGNATURE",
  0x22: "LC_DYLD_INFO",
  0x80000018: "LC_LOAD_WEAK_DYLIB",
  0x1f: "LC_REEXPORT_DYLIB",
  0x20: "LC_LAZY_LOAD_DYLIB",
  0x21: "LC_ENCRYPTION_INFO",
  0x24: "LC_VERSION_MIN_MACOSX",
  0x25: "LC_VERSION_MIN_IPHONEOS",
  0x26: "LC_FUNCTION_STARTS",
  0x27: "LC_DYLD_ENVIRONMENT",
  0x29: "LC_DATA_IN_CODE",
  0x2a: "LC_SOURCE_VERSION",
  0x2b: "LC_DYLIB_CODE_SIGN_DRS",
  0x2c: "LC_ENCRYPTION_INFO_64",
  0x2e: "LC_LINKER_OPTION",
  0x2f: "LC_LINKER_OPTIMIZATION_HINT",
  0x32: "LC_BUILD_VERSION",
  0x33: "LC_DYLD_EXPORTS_TRIE",
  0x34: "LC_DYLD_CHAINED_FIXUPS",
  0x8000001c: "LC_RPATH",
  0x80000022: "LC_DYLD_INFO_ONLY",
  0x80000028: "LC_MAIN",
  0x80000029: "LC_DATA_IN_CODE",
  0x8000002f: "LC_LINKER_OPTIMIZATION_HINT"
};

/** The types of the files of Mach-O. */
const MACHO_FILE_TYPES: Record<number, string> = {
  1: "object",
  2: "executable",
  3: "fixed virtual memory shared library",
  4: "core",
  5: "preload",
  6: "dynamically linked shared library",
  7: "dynamically linked editor",
  8: "bundle",
  9: "dynamically linked bundle",
  10: "shared memory core",
  11: "kernel extension"
};

/** Reads a number of little or big endian. */
function readNumber(bytes: Uint8Array, offset: number, size: number, little: boolean): number {
  let value = 0;
  if (little) {
    for (let index = size - 1; index >= 0; index -= 1) value = value * 256 + (bytes[offset + index] ?? 0);
  } else {
    for (let index = 0; index < size; index += 1) value = value * 256 + (bytes[offset + index] ?? 0);
  }
  return value;
}

/** Reads the text that ends at the byte zero. */
function readCString(bytes: Uint8Array, offset: number, limit = 512): string {
  if (offset < 0 || offset >= bytes.length) return "";
  let end = offset;
  while (end < bytes.length && end - offset < limit && bytes[end] !== 0) end += 1;
  let text = "";
  for (let index = offset; index < end; index += 1) text += String.fromCharCode(bytes[index] ?? 0);
  return text;
}

/** Tells the format of a file, by its first bytes. */
export function detectExecutableFormat(bytes: Uint8Array): "elf" | "pe" | "macho" | undefined {
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return "elf";
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return "pe";
  if (bytes.length >= 4) {
    const magic = readNumber(bytes, 0, 4, false);
    if (magic === 0xfeedface || magic === 0xfeedfacf || magic === 0xcefaedfe || magic === 0xcffaedfe) return "macho";
  }
  return undefined;
}

/** The names of the flags of the sections of ELF. */
function elfSectionFlags(flags: number): string[] {
  const names: string[] = [];
  if (flags & 0x1) names.push("WRITE");
  if (flags & 0x2) names.push("ALLOC");
  if (flags & 0x4) names.push("EXECINSTR");
  if (flags & 0x10) names.push("MERGE");
  if (flags & 0x20) names.push("STRINGS");
  if (flags & 0x40) names.push("INFO_LINK");
  if (flags & 0x80) names.push("LINK_ORDER");
  if (flags & 0x100) names.push("OS_NONCONFORMING");
  if (flags & 0x200) names.push("GROUP");
  if (flags & 0x400) names.push("TLS");
  return names;
}

/** Reads an executable of ELF. */
function readElf(bytes: Uint8Array): { summary: Record<string, unknown>; data: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  if (bytes.length < 52) throw new InspectionError("The file is too short to hold the header of ELF.");
  const is64 = bytes[4] === 2;
  const little = bytes[5] !== 2;
  const elfType = readNumber(bytes, 16, 2, little);
  const machine = readNumber(bytes, 18, 2, little);
  const entry = readNumber(bytes, 24, is64 ? 8 : 4, little);
  const phoff = readNumber(bytes, is64 ? 32 : 28, is64 ? 8 : 4, little);
  const shoff = readNumber(bytes, is64 ? 40 : 32, is64 ? 8 : 4, little);
  const phentsize = readNumber(bytes, is64 ? 54 : 42, 2, little);
  const phnum = readNumber(bytes, is64 ? 56 : 44, 2, little);
  const shentsize = readNumber(bytes, is64 ? 58 : 46, 2, little);
  const shnum = readNumber(bytes, is64 ? 60 : 48, 2, little);
  const shstrndx = readNumber(bytes, is64 ? 62 : 50, 2, little);

  // The program headers.
  const segments: Array<Record<string, unknown>> = [];
  for (let index = 0; index < phnum; index += 1) {
    const offset = phoff + index * phentsize;
    if (offset + phentsize > bytes.length) break;
    const type = readNumber(bytes, offset, 4, little);
    const flags = is64 ? readNumber(bytes, offset + 4, 4, little) : readNumber(bytes, offset + 24, 4, little);
    const fileOffset = readNumber(bytes, offset + (is64 ? 8 : 4), is64 ? 8 : 4, little);
    const virtualAddress = readNumber(bytes, offset + (is64 ? 16 : 8), is64 ? 8 : 4, little);
    const fileSize = readNumber(bytes, offset + (is64 ? 32 : 16), is64 ? 8 : 4, little);
    const memorySize = readNumber(bytes, offset + (is64 ? 40 : 20), is64 ? 8 : 4, little);
    const align = readNumber(bytes, offset + (is64 ? 48 : 28), is64 ? 8 : 4, little);
    const flagNames = [1, 2, 4]
      .filter((bit) => (flags & bit) !== 0)
      .map((bit) => ELF_SEGMENT_FLAGS[bit] ?? "?");
    segments.push({
      type: ELF_SEGMENT_TYPES[type] ?? `0x${type.toString(16)}`,
      flags: flagNames.join(""),
      offset: fileOffset,
      virtualAddress,
      fileSize,
      memorySize,
      align
    });
  }

  // The section headers, and the names that the table of the strings holds.
  const rawSections: Array<{ nameOffset: number; type: number; flags: number; address: number; offset: number; size: number; link: number; entsize: number }> = [];
  for (let index = 0; index < shnum; index += 1) {
    const offset = shoff + index * shentsize;
    if (offset + shentsize > bytes.length) break;
    rawSections.push({
      nameOffset: readNumber(bytes, offset, 4, little),
      type: readNumber(bytes, offset + 4, 4, little),
      flags: readNumber(bytes, offset + 8, is64 ? 8 : 4, little),
      address: readNumber(bytes, offset + (is64 ? 16 : 12), is64 ? 8 : 4, little),
      offset: readNumber(bytes, offset + (is64 ? 24 : 16), is64 ? 8 : 4, little),
      size: readNumber(bytes, offset + (is64 ? 32 : 20), is64 ? 8 : 4, little),
      link: readNumber(bytes, offset + (is64 ? 40 : 24), 4, little),
      entsize: readNumber(bytes, offset + (is64 ? 56 : 36), is64 ? 8 : 4, little)
    });
  }
  const stringSection = rawSections[shstrndx];
  const sectionNames = (nameOffset: number): string => {
    if (!stringSection) return "";
    return readCString(bytes, stringSection.offset + nameOffset);
  };

  const sections = rawSections.map((section) => ({
    name: sectionNames(section.nameOffset),
    type: ELF_SECTION_TYPES[section.type] ?? `0x${section.type.toString(16)}`,
    flags: elfSectionFlags(section.flags),
    address: section.address,
    offset: section.offset,
    size: section.size
  }));

  // The dynamic section, and the libraries that it names.
  const dynamicSection = sections.find((section) => section.type === "DYNAMIC");
  const needed: string[] = [];
  const dynamic: Array<{ tag: string; value: string | number }> = [];
  let runPath: string | undefined;
  let soname: string | undefined;
  if (dynamicSection) {
    const dynamicSectionRaw = rawSections[rawSections.findIndex((section) => section.type === 6)];
    const strtab = sections.findIndex((section) => section.type === "STRTAB");
    const strtabRaw = rawSections[strtab];
    for (let offset = dynamicSectionRaw.offset; offset + 16 <= dynamicSectionRaw.offset + dynamicSectionRaw.size; offset += is64 ? 16 : 8) {
      const tag = readNumber(bytes, offset, is64 ? 8 : 4, little);
      const value = readNumber(bytes, offset + (is64 ? 8 : 4), is64 ? 8 : 4, little);
      const name = ELF_DYNAMIC_TAGS[tag] ?? `0x${tag.toString(16)}`;
      dynamic.push({ tag: name, value });
      if (tag === 0) break;
      if ((tag === 1 || tag === 14 || tag === 15 || tag === 29) && strtabRaw) {
        const text = readCString(bytes, strtabRaw.offset + value);
        if (tag === 1) needed.push(text);
        if (tag === 14) soname = text;
        if (tag === 15 || tag === 29) runPath = text;
      }
    }
  }

  // The symbols that the file exports.
  const symbols: string[] = [];
  const dynamicSymbols = rawSections.findIndex((section) => section.type === 11);
  const symbolString = rawSections.findIndex((section) => section.type === 3 && section !== rawSections[dynamicSymbols]);
  if (dynamicSymbols >= 0) {
    const symbolSection = rawSections[dynamicSymbols];
    const stringRaw = rawSections[symbolString] ?? rawSections.find((section) => section.type === 3);
    if (stringRaw) {
      const count = symbolSection.entsize ? Math.floor(symbolSection.size / symbolSection.entsize) : 0;
      for (let index = 0; index < count && symbols.length < 200; index += 1) {
        const offset = symbolSection.offset + index * symbolSection.entsize;
        const nameOffset = readNumber(bytes, offset, 4, little);
        const info = bytes[offset + 4] ?? 0;
        const shndx = readNumber(bytes, offset + 6, 2, little);
        // The symbols that the file exports, and the undefined ones.
        if ((info & 0xf) !== 0 || shndx === 0) continue;
        const name = readCString(bytes, stringRaw.offset + nameOffset);
        if (name) symbols.push(name);
      }
    }
  }

  // The identifier of the build.
  let buildId: string | undefined;
  const noteSection = rawSections.find((section) => section.type === 7);
  if (noteSection) {
    for (let offset = noteSection.offset; offset + 12 <= noteSection.offset + noteSection.size; ) {
      const namesz = readNumber(bytes, offset, 4, little);
      const descsz = readNumber(bytes, offset + 4, 4, little);
      const type = readNumber(bytes, offset + 8, 4, little);
      const name = readCString(bytes, offset + 12);
      const description = bytes.slice(offset + 12 + namesz, offset + 12 + namesz + descsz);
      if (name === "GNU" && type === 3) {
        buildId = [...description].map((byte) => byte.toString(16).padStart(2, "0")).join("");
      }
      offset += 12 + Math.ceil(namesz / 4) * 4 + Math.ceil(descsz / 4) * 4;
    }
  }

  const stripped = !sections.some((section) => section.type === "SYMTAB");
  const executableStack = segments.some(
    (segment) => segment.type === "GNU_STACK" && String(segment.flags).includes("X")
  );
  const entrySegment = segments.find(
    (segment) =>
      segment.type === "LOAD" &&
      entry >= Number(segment.virtualAddress) &&
      entry < Number(segment.virtualAddress) + Number(segment.memorySize)
  );

  if (stripped) {
    findings.push(
      finding(
        "info",
        "The file does not carry the table of the symbols",
        "Only the symbols that the file needs at the run time remain. The names of the functions of the program are gone."
      )
    );
  }
  if (executableStack) {
    findings.push(
      finding(
        "warning",
        "The file asks for a stack that it can execute",
        "The segment GNU_STACK carries the right to execute. A program that does not need it should not ask for it."
      )
    );
  }
  if (!entrySegment) {
    findings.push(
      finding(
        "warning",
        "The entry point is outside of the segments that are loaded",
        `The entry point is at ${entry}, and no segment of the file covers it.`
      )
    );
  }
  findings.push(
    finding(
      "ok",
      "The file was read",
      `The file is an executable of ELF for ${ELF_MACHINES[machine] ?? `the machine ${machine}`}, with ${sections.length} sections and ${segments.length} segments.`
    )
  );

  return {
    summary: {
      format: "ELF",
      bits: is64 ? 64 : 32,
      endian: little ? "little" : "big",
      type: elfType === 2 ? "executable" : elfType === 3 ? "shared object" : `type ${elfType}`,
      machine: ELF_MACHINES[machine] ?? `machine ${machine}`,
      entry,
      sections: sections.length,
      segments: segments.length,
      libraries: needed.length,
      buildId: buildId ?? "none"
    },
    data: {
      sections,
      segments,
      libraries: needed,
      runPath: runPath ?? null,
      soname: soname ?? null,
      symbols,
      buildId: buildId ?? null,
      dynamic
    },
    findings
  };
}

/** Reads an executable of PE. */
function readPe(bytes: Uint8Array): { summary: Record<string, unknown>; data: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  if (bytes.length < 0x40) throw new InspectionError("The file is too short to hold the header of PE.");
  const peOffset = readNumber(bytes, 0x3c, 4, true);
  if (peOffset + 24 > bytes.length) throw new InspectionError("The file does not hold the header of PE.");
  if (bytes[peOffset] !== 0x50 || bytes[peOffset + 1] !== 0x45 || bytes[peOffset + 2] !== 0 || bytes[peOffset + 3] !== 0) {
    throw new InspectionError("The file does not carry the signature of PE.");
  }
  const coff = peOffset + 4;
  const machine = readNumber(bytes, coff, 2, true);
  const sectionCount = readNumber(bytes, coff + 2, 2, true);
  const timestamp = readNumber(bytes, coff + 4, 4, true);
  const optionalSize = readNumber(bytes, coff + 16, 2, true);
  const characteristics = readNumber(bytes, coff + 18, 2, true);
  const optional = coff + 20;
  const magic = readNumber(bytes, optional, 2, true);
  const is64 = magic === 0x20b;
  const linkerMajor = bytes[optional + 2] ?? 0;
  const linkerMinor = bytes[optional + 3] ?? 0;
  const sizeOfCode = readNumber(bytes, optional + 4, 4, true);
  const entryPoint = readNumber(bytes, optional + 16, 4, true);
  const baseOfCode = readNumber(bytes, optional + 20, 4, true);
  const imageBase = is64 ? readNumber(bytes, optional + 24, 8, true) : readNumber(bytes, optional + 28, 4, true);
  const sectionAlignment = readNumber(bytes, optional + 32, 4, true);
  const fileAlignment = readNumber(bytes, optional + 36, 4, true);
  const sizeOfImage = readNumber(bytes, optional + 56, 4, true);
  const sizeOfHeaders = readNumber(bytes, optional + 60, 4, true);
  const checksum = readNumber(bytes, optional + 64, 4, true);
  const subsystem = readNumber(bytes, optional + 68, 2, true);
  const dllCharacteristics = readNumber(bytes, optional + 70, 2, true);
  const directoryCount = readNumber(bytes, optional + (is64 ? 108 : 92), 4, true);
  const directoriesOffset = optional + (is64 ? 112 : 96);

  const directories: Array<{ name: string; address: number; size: number }> = [];
  const directoryNames = ["Export", "Import", "Resource", "Exception", "Certificate", "Base relocation", "Debug", "Architecture", "Global pointer", "TLS", "Load configuration", "Bound import", "IAT", "Delay import", "CLR runtime", "Reserved"];
  for (let index = 0; index < Math.min(directoryCount, 16); index += 1) {
    const offset = directoriesOffset + index * 8;
    if (offset + 8 > bytes.length) break;
    directories.push({
      name: directoryNames[index] ?? `Directory ${index}`,
      address: readNumber(bytes, offset, 4, true),
      size: readNumber(bytes, offset + 4, 4, true)
    });
  }

  // The sections.
  const sectionOffset = optional + optionalSize;
  const sections: Array<Record<string, unknown>> = [];
  for (let index = 0; index < sectionCount; index += 1) {
    const offset = sectionOffset + index * 40;
    if (offset + 40 > bytes.length) break;
    let name = "";
    for (let character = 0; character < 8; character += 1) {
      const code = bytes[offset + character] ?? 0;
      if (!code) break;
      name += String.fromCharCode(code);
    }
    const virtualSize = readNumber(bytes, offset + 8, 4, true);
    const virtualAddress = readNumber(bytes, offset + 12, 4, true);
    const rawSize = readNumber(bytes, offset + 16, 4, true);
    const rawOffset = readNumber(bytes, offset + 20, 4, true);
    const flags = readNumber(bytes, offset + 36, 4, true);
    sections.push({
      name,
      virtualSize,
      virtualAddress,
      rawSize,
      rawOffset,
      flags: Object.entries(PE_SECTION_FLAGS)
        .filter(([bit]) => (flags & Number(bit)) !== 0)
        .map(([, label]) => label)
    });
  }

  // The addresses of the tables of the file are the addresses that the
  // program uses when it runs, and the sections map them to the places of
  // the file.
  const toOffset = (rva: number): number => {
    for (const section of sections) {
      const virtualAddress = Number(section.virtualAddress);
      const size = Math.max(Number(section.virtualSize), Number(section.rawSize));
      if (rva >= virtualAddress && rva < virtualAddress + size) {
        return Number(section.rawOffset) + (rva - virtualAddress);
      }
    }
    return rva;
  };

  // The imports.
  const imports: Array<{ library: string; symbols: string[] }> = [];
  const importDirectory = directories.find((directory) => directory.name === "Import");
  if (importDirectory?.address) {
    const table = toOffset(importDirectory.address);
    for (let index = 0; index < 256; index += 1) {
      const descriptor = table + index * 20;
      if (descriptor + 20 > bytes.length) break;
      const originalFirstThunk = readNumber(bytes, descriptor, 4, true);
      const nameRva = readNumber(bytes, descriptor + 12, 4, true);
      const firstThunk = readNumber(bytes, descriptor + 16, 4, true);
      if (!nameRva && !firstThunk) break;
      const library = readCString(bytes, toOffset(nameRva));
      const symbols: string[] = [];
      const entries = toOffset(originalFirstThunk || firstThunk);
      for (let entry = 0; entry < 512; entry += 1) {
        const pointer = entries + entry * (is64 ? 8 : 4);
        if (pointer + (is64 ? 8 : 4) > bytes.length) break;
        const value = readNumber(bytes, pointer, is64 ? 8 : 4, true);
        if (!value) break;
        if (value & 0x80000000) {
          symbols.push(`ordinal ${value & 0xffff}`);
          continue;
        }
        const name = toOffset(value);
        const symbol = readCString(bytes, name + 2);
        symbols.push(symbol || `ordinal ${value & 0xffff}`);
      }
      imports.push({ library, symbols });
    }
  }

  // The exports.
  const exports: { library?: string; functions: string[] } = { functions: [] };
  const exportDirectory = directories.find((directory) => directory.name === "Export");
  if (exportDirectory?.address) {
    const base = toOffset(exportDirectory.address);
    const nameRva = readNumber(bytes, base + 12, 4, true);
    const numberOfNames = readNumber(bytes, base + 24, 4, true);
    const namesRva = readNumber(bytes, base + 32, 4, true);
    exports.library = readCString(bytes, toOffset(nameRva));
    for (let index = 0; index < Math.min(numberOfNames, 512); index += 1) {
      const pointer = toOffset(readNumber(bytes, toOffset(namesRva) + index * 4, 4, true));
      const symbol = readCString(bytes, pointer);
      if (symbol) exports.functions.push(symbol);
    }
  }

  // The path of the symbols, in the directory of the debugging.
  let pdbPath: string | undefined;
  const debugDirectory = directories.find((directory) => directory.name === "Debug");
  if (debugDirectory?.address) {
    const base = toOffset(debugDirectory.address);
    for (let index = 0; index < 32; index += 1) {
      const entry = base + index * 28;
      if (entry + 28 > bytes.length) break;
      const type = readNumber(bytes, entry + 12, 4, true);
      const sizeOfData = readNumber(bytes, entry + 16, 4, true);
      const pointerToRawData = readNumber(bytes, entry + 24, 4, true);
      if (type === 2 && pointerToRawData && sizeOfData > 16) {
        // The entry of CodeView holds the signature "RSDS" or "NB10", and the
        // path of the file of the symbols comes after them.
        const signature = readCString(bytes, pointerToRawData, 4);
        const start = signature === "NB10" ? 16 : 24;
        pdbPath = readCString(bytes, pointerToRawData + start, sizeOfData - start);
        break;
      }
      if (type === 0) break;
    }
  }

  // The signature of Authenticode.
  const certificateDirectory = directories.find((directory) => directory.name === "Certificate");
  let signed = false;
  if (certificateDirectory?.size) {
    const length = readNumber(bytes, certificateDirectory.address, 4, true);
    const revision = bytes[certificateDirectory.address + 4] ?? 0;
    const type = bytes[certificateDirectory.address + 5] ?? 0;
    signed = length > 8 && type === 2;
    if (signed) {
      findings.push(
        finding(
          "ok",
          "The file carries a signature of Authenticode",
          `The signature holds ${length - 8} bytes, in the revision ${revision === 0x200 ? "2" : revision}.`
        )
      );
    }
  }
  if (!signed) {
    findings.push(
      finding(
        "warning",
        "The file carries no signature of Authenticode",
        "The table of the certificates is empty, so the system and the browsers will not trust the file."
      )
    );
  }

  const nxCompatible = (dllCharacteristics & 0x0100) !== 0;
  const aslr = (dllCharacteristics & 0x0040) !== 0;
  const highEntropy = (dllCharacteristics & 0x0020) !== 0;
  const isDll = (characteristics & 0x2000) !== 0;

  if (!nxCompatible) {
    findings.push(
      finding(
        "warning",
        "The file does not ask for a stack that it cannot execute",
        "The flag NX_COMPAT is missing, so the stack of the process may be executable."
      )
    );
  }
  if (!aslr) {
    findings.push(
      finding(
        "warning",
        "The file does not ask for the addresses that move",
        "The flag DYNAMIC_BASE is missing, so the program loads at the same address every time."
      )
    );
  }

  const importedSymbols = imports.reduce((total, item) => total + item.symbols.length, 0);
  findings.push(
    finding(
      "ok",
      "The file was read",
      `The file is a ${isDll ? "library" : "program"} of PE for ${PE_MACHINES[machine] ?? `the machine ${machine}`}, with ${sections.length} sections and ${imports.length} libraries.`
    )
  );

  return {
    summary: {
      format: "PE",
      bits: is64 ? 64 : 32,
      type: isDll ? "library" : "program",
      machine: PE_MACHINES[machine] ?? `machine ${machine}`,
      linker: `${linkerMajor}.${linkerMinor}`,
      entryPoint,
      imageBase,
      sections: sections.length,
      libraries: imports.length,
      importedSymbols,
      exportedSymbols: exports.functions.length,
      subsystem: PE_SUBSYSTEMS[subsystem] ?? `subsystem ${subsystem}`,
      signed,
      pdbPath: pdbPath ?? "none",
      timestamp: new Date(timestamp * 1000).toISOString()
    },
    data: {
      sections,
      directories,
      imports,
      exports,
      pdbPath: pdbPath ?? null,
      characteristics: Object.entries(PE_CHARACTERISTICS)
        .filter(([bit]) => (characteristics & Number(bit)) !== 0)
        .map(([, label]) => label),
      security: { nxCompatible, aslr, highEntropy },
      sizeOfCode,
      baseOfCode,
      sizeOfImage,
      sizeOfHeaders,
      checksum,
      sectionAlignment,
      fileAlignment
    },
    findings
  };
}

/** Reads an executable of Mach-O. */
function readMacho(bytes: Uint8Array): { summary: Record<string, unknown>; data: Record<string, unknown>; findings: Finding[] } {
  const findings: Finding[] = [];
  if (bytes.length < 28) throw new InspectionError("The file is too short to hold the header of Mach-O.");
  const magic = readNumber(bytes, 0, 4, false);
  const is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  const little = magic === 0xcefaedfe || magic === 0xcffaedfe;
  const cpu = readNumber(bytes, 4, 4, little);
  const cpuSubtype = readNumber(bytes, 8, 4, little);
  const fileType = readNumber(bytes, 12, 4, little);
  const commandCount = readNumber(bytes, 16, 4, little);
  const commandSize = readNumber(bytes, 20, 4, little);
  const flags = readNumber(bytes, 24, 4, little);

  const segments: Array<Record<string, unknown>> = [];
  const libraries: string[] = [];
  const commands: Array<{ type: string; detail?: string }> = [];
  let uuid: string | undefined;
  let codeSignature: { offset: number; size: number } | undefined;
  let entryOffset: number | undefined;
  let minOs: string | undefined;
  let symbolCount = 0;
  let stringTableOffset = 0;
  let stringTableSize = 0;
  let symbolTableOffset = 0;

  let offset = is64 ? 32 : 28;
  for (let index = 0; index < commandCount; index += 1) {
    if (offset + 8 > bytes.length) break;
    const command = readNumber(bytes, offset, 4, little);
    const size = readNumber(bytes, offset + 4, 4, little);
    if (size < 8) break;
    // The flag LC_REQ_DYLD marks the commands that the system of the files
    // added later, and it does not belong to the type of the command.
    const name = MACHO_COMMANDS[command] ?? MACHO_COMMANDS[command & 0x7fffffff] ?? `0x${command.toString(16)}`;

    if (command === 0x1 || command === 0x19) {
      const wide = command === 0x19;
      let segmentName = "";
      for (let character = 0; character < 16; character += 1) {
        const code = bytes[offset + 8 + character] ?? 0;
        if (!code) break;
        segmentName += String.fromCharCode(code);
      }
      const vmaddr = readNumber(bytes, offset + (wide ? 24 : 20), wide ? 8 : 4, little);
      const vmsize = readNumber(bytes, offset + (wide ? 32 : 24), wide ? 8 : 4, little);
      const fileoff = readNumber(bytes, offset + (wide ? 40 : 28), wide ? 8 : 4, little);
      const filesize = readNumber(bytes, offset + (wide ? 48 : 32), wide ? 8 : 4, little);
      const maxprot = readNumber(bytes, offset + (wide ? 56 : 36), 4, little);
      const initprot = readNumber(bytes, offset + (wide ? 60 : 40), 4, little);
      const nsects = readNumber(bytes, offset + (wide ? 64 : 44), 4, little);
      const segment = {
        name: segmentName,
        virtualAddress: vmaddr,
        virtualSize: vmsize,
        fileOffset: fileoff,
        fileSize: filesize,
        maxProtection: maxprot,
        initialProtection: initprot,
        sections: [] as Array<Record<string, unknown>>
      };
      let sectionOffset = offset + (wide ? 72 : 56);
      for (let sectionIndex = 0; sectionIndex < nsects; sectionIndex += 1) {
        if (sectionOffset + (wide ? 80 : 68) > bytes.length) break;
        let sectionName = "";
        for (let character = 0; character < 16; character += 1) {
          const code = bytes[sectionOffset + character] ?? 0;
          if (!code) break;
          sectionName += String.fromCharCode(code);
        }
        let sectionSegment = "";
        for (let character = 0; character < 16; character += 1) {
          const code = bytes[sectionOffset + 16 + character] ?? 0;
          if (!code) break;
          sectionSegment += String.fromCharCode(code);
        }
        const address = readNumber(bytes, sectionOffset + (wide ? 32 : 24), wide ? 8 : 4, little);
        const size = readNumber(bytes, sectionOffset + (wide ? 40 : 28), wide ? 8 : 4, little);
        const sectionFileOffset = readNumber(bytes, sectionOffset + (wide ? 48 : 32), wide ? 8 : 4, little);
        const sectionFlags = readNumber(bytes, sectionOffset + (wide ? 64 : 56), 4, little);
        segment.sections.push({
          name: sectionName,
          segment: sectionSegment,
          address,
          size,
          fileOffset: sectionFileOffset,
          flags: sectionFlags
        });
        sectionOffset += wide ? 80 : 68;
      }
      segments.push(segment);
      commands.push({ type: name, detail: segmentName });
    } else if (command === 0xc || command === 0xd || command === 0x80000018 || command === 0x8000001f || command === 0x20) {
      const nameOffset = readNumber(bytes, offset + 8, 4, little);
      const library = readCString(bytes, offset + nameOffset);
      if (library) libraries.push(library);
      commands.push({ type: name, detail: library });
    } else if (command === 0x1b) {
      const parts: string[] = [];
      for (let index = 0; index < 16; index += 1) parts.push((bytes[offset + 8 + index] ?? 0).toString(16).padStart(2, "0"));
      uuid = parts.join("");
      commands.push({ type: name, detail: uuid });
    } else if (command === 0x1d) {
      const dataOffset = readNumber(bytes, offset + 8, 4, little);
      const dataSize = readNumber(bytes, offset + 12, 4, little);
      codeSignature = { offset: dataOffset, size: dataSize };
      commands.push({ type: name, detail: `${dataSize} bytes` });
    } else if (command === 0x80000028) {
      entryOffset = readNumber(bytes, offset + 8, 8, little);
      commands.push({ type: name, detail: `offset ${entryOffset}` });
    } else if (command === 0x2) {
      symbolTableOffset = readNumber(bytes, offset + 8, 4, little);
      symbolCount = readNumber(bytes, offset + 12, 4, little);
      stringTableOffset = readNumber(bytes, offset + 16, 4, little);
      stringTableSize = readNumber(bytes, offset + 20, 4, little);
      commands.push({ type: name, detail: `${symbolCount} symbols` });
    } else if (command === 0x32) {
      const platform = readNumber(bytes, offset + 8, 4, little);
      const minVersion = readNumber(bytes, offset + 12, 4, little);
      const sdkVersion = readNumber(bytes, offset + 16, 4, little);
      const formatVersion = (value: number): string =>
        `${value >>> 16}.${(value >>> 8) & 0xff}.${value & 0xff}`;
      minOs = formatVersion(minVersion);
      commands.push({
        type: name,
        detail: `platform ${platform}, the system ${minOs}, the kit ${formatVersion(sdkVersion)}`
      });
    } else if (command === 0x8000001c || command === 0xe) {
      const nameOffset = readNumber(bytes, offset + 8, 4, little);
      const path = readCString(bytes, offset + nameOffset);
      commands.push({ type: name, detail: path });
    } else {
      commands.push({ type: name });
    }
    offset += size;
  }

  // The symbols that the file exports.
  const symbols: string[] = [];
  if (symbolTableOffset && stringTableOffset) {
    const entrySize = is64 ? 16 : 12;
    for (let index = 0; index < Math.min(symbolCount, 500); index += 1) {
      const entry = symbolTableOffset + index * entrySize;
      if (entry + entrySize > bytes.length) break;
      const nameOffset = readNumber(bytes, entry, 4, little);
      const type = bytes[entry + 4] ?? 0;
      const section = bytes[entry + 5] ?? 0;
      // The symbols that the file defines, and the undefined ones.
      if ((type & 0x0e) !== 0x0e) continue;
      if (section & 0x80) continue;
      const name = readCString(bytes, stringTableOffset + nameOffset);
      if (name && symbols.length < 200) symbols.push(name);
    }
  }

  const signed = Boolean(codeSignature);
  if (!signed) {
    findings.push(
      finding(
        "warning",
        "The file carries no signature of code",
        "The system will refuse to run the file on a computer that requires the signatures."
      )
    );
  }
  if (flags & 0x200000) {
    findings.push(
      finding(
        "warning",
        "The file asks for a stack that it can execute",
        "The flag MH_NO_HEAP_EXECUTION is missing, so the heap of the process may be executable."
      )
    );
  }
  findings.push(
    finding(
      "ok",
      "The file was read",
      `The file is a ${MACHO_FILE_TYPES[fileType] ?? `file of type ${fileType}`} of Mach-O for ${MACHO_CPUS[cpu] ?? `the processor ${cpu}`}, with ${commandCount} commands and ${libraries.length} libraries.`
    )
  );

  return {
    summary: {
      format: "Mach-O",
      bits: is64 ? 64 : 32,
      endian: little ? "little" : "big",
      type: MACHO_FILE_TYPES[fileType] ?? `type ${fileType}`,
      machine: MACHO_CPUS[cpu] ?? `processor ${cpu}`,
      cpuSubtype,
      commands: commandCount,
      segments: segments.length,
      libraries: libraries.length,
      symbols: symbols.length,
      signed,
      uuid: uuid ?? "none",
      minimumOs: minOs ?? "none"
    },
    data: {
      segments,
      libraries,
      symbols,
      commands,
      uuid: uuid ?? null,
      codeSignature: codeSignature ?? null,
      entryOffset: entryOffset ?? null,
      minimumOs: minOs ?? null,
      flags
    },
    findings
  };
}

/** Reads an executable of one of the three formats. */
export function inspectExecutable(input: ExecutableInput): InspectionResult {
  const raw = (input.file ?? "").trim();
  if (!raw) throw new InspectionError("Choose an executable, or paste it as hexadecimal or as Base64.");
  const bytes = decodeBinary(raw);
  if (!bytes.length) throw new InspectionError("The payload holds no executable.");

  const detected = detectExecutableFormat(bytes);
  const mode = input.mode && input.mode !== "auto" ? input.mode : detected;
  if (!mode) {
    throw new InspectionError("The file is neither an executable of ELF, nor of PE, nor of Mach-O.");
  }
  if (detected && mode !== detected) {
    throw new InspectionError(`The file is a file of ${detected.toUpperCase()}, not of ${mode.toUpperCase()}.`);
  }

  const result = mode === "elf" ? readElf(bytes) : mode === "pe" ? readPe(bytes) : readMacho(bytes);
  return {
    summary: { ...result.summary, bytes: bytes.length },
    findings: result.findings,
    data: result.data
  };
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
