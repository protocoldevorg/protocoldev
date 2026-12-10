#!/usr/bin/env node
/**
 * Generates the fixtures of the inspector of the executables.
 *
 * The files of ELF come from the test data of the project pyelftools (public
 * domain), and the files of PE come from the test data of the project goblin
 * (MIT). The file of Mach-O is built by the script itself: it writes a small
 * program in C, compiles it with the compiler of the system, and keeps the
 * result.
 *
 * Every file is read a second time by another implementation: the package
 * elfy (MIT) reads the files of ELF, the package pefile (MIT) reads the
 * files of PE, and the package macho (MIT) reads the file of Mach-O. The
 * readings of the reference are stored with the files, and the test suite
 * compares the inspector with them.
 *
 * The script writes the files fixtures.json and expectations.json into the
 * folder of the fixtures.
 */

import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));

const { parse: parseElf } = require("elfy");
const { parse: parseMacho } = require("macho");

const PYELFTOOLS = "https://raw.githubusercontent.com/eliben/pyelftools/master/test/testfiles_for_unittests";
const GOBLIN = "https://raw.githubusercontent.com/m4b/goblin/master/tests/bins/pe";

const ELF_FILES = [
  { name: "sample-exe64", url: `${PYELFTOOLS}/sample_exe64.elf`, note: "a program of 64 bits" },
  { name: "library-versioned64", url: `${PYELFTOOLS}/lib_versioned64.so.elf`, note: "a shared library with versioned symbols" },
  { name: "aarch64-big-endian", url: `${PYELFTOOLS}/aarch64_be_gnu_hash.so.elf`, note: "a library of AArch64 that stores its numbers in the other order" },
  { name: "mips32", url: `${PYELFTOOLS}/simple_gcc.elf.mips`, note: "a program of MIPS" }
];

const PE_FILES = [
  { name: "imports", url: `${GOBLIN}/well_formed_import.exe.bin`, note: "a program that imports a function of the kernel" },
  { name: "resources", url: `${GOBLIN}/has_res_full_version_and_manifest.exe.bin`, note: "a program that carries resources and a manifest" },
  { name: "debug-directory", url: `${GOBLIN}/debug_directories-msvc.exe.bin`, note: "a program that carries the directory of the debugging" }
];

/** The program of Mach-O, with the source that the script writes. */
const MACHO_SOURCE = `#include <stdio.h>
#include <math.h>

extern int helper(int value);

int main(int argc, char **argv) {
    printf("toolbox %d %f\\n", argc, sqrt(2.0));
    return helper(argc);
}
`;

const MACHO_LIBRARY = `int helper(int value) {
    return value + 1;
}
`;

/** Reads a file of the network. */
async function readRemote(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`The file ${url} could not be read: ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

/** Builds the file of Mach-O with the compiler of the system. */
async function buildMacho() {
  const folder = mkdtempSync(join(tmpdir(), "toolbox-macho-"));
  const source = join(folder, "main.c");
  const library = join(folder, "helper.c");
  const output = join(folder, "toolbox-macho");
  await writeFile(source, MACHO_SOURCE, "utf8");
  await writeFile(library, MACHO_LIBRARY, "utf8");
  execFileSync("cc", ["-o", output, source, library, "-lm"], { stdio: "inherit" });
  const { readFile } = await import("node:fs/promises");
  return readFile(output);
}

/** Reads a file of PE with the reference implementation. */
function readPeWithPython(path) {
  const script = `
import json, pefile, sys
pe = pefile.PE(sys.argv[1])
imports = {}
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for descriptor in pe.DIRECTORY_ENTRY_IMPORT:
        imports[descriptor.dll.decode(errors="replace")] = [
            entry.name.decode(errors="replace") if entry.name else f"ordinal {entry.ordinal}"
            for entry in descriptor.imports
        ]
exports = []
if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if symbol.name:
            exports.append(symbol.name.decode(errors="replace"))
pdb = None
if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
    for debug in pe.DIRECTORY_ENTRY_DEBUG:
        if debug.struct.Type == 2 and hasattr(debug, "entry"):
            try:
                pdb = debug.entry.PdbFileName.decode(errors="replace").rstrip("\\x00")
            except AttributeError:
                pdb = None
        if pdb:
            break
sections = [
    {
        "name": section.Name.decode(errors="replace").rstrip("\\x00"),
        "sizeOfRawData": section.SizeOfRawData,
        "virtualAddress": section.VirtualAddress,
        "virtualSize": section.Misc_VirtualSize,
        "characteristics": section.Characteristics,
    }
    for section in pe.sections
]
print(json.dumps({
    "machine": pe.FILE_HEADER.Machine,
    "numberOfSections": pe.FILE_HEADER.NumberOfSections,
    "timestamp": pe.FILE_HEADER.TimeDateStamp,
    "characteristics": pe.FILE_HEADER.Characteristics,
    "entryPoint": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
    "imageBase": pe.OPTIONAL_HEADER.ImageBase,
    "subsystem": pe.OPTIONAL_HEADER.Subsystem,
    "dllCharacteristics": pe.OPTIONAL_HEADER.DllCharacteristics,
    "sections": sections,
    "imports": imports,
    "exports": exports,
    "pdb": pdb,
    "isDll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
}))
`;
  const output = execFileSync("python3", ["-c", script, path], { encoding: "utf8" });
  return JSON.parse(output);
}

async function main() {
  const fixtures = { elf: [], pe: [], macho: [] };

  for (const entry of ELF_FILES) {
    const bytes = await readRemote(entry.url);
    const reference = parseElf(bytes);
    const file = `${entry.name}.elf`;
    await writeFile(resolve(here, file), bytes);
    fixtures.elf.push({
      name: entry.name,
      file,
      note: entry.note,
      reference: {
        class: reference.class,
        endian: reference.endian,
        type: reference.type,
        machine: reference.machine,
        entry: reference.entry,
        sections: reference.body.sections.length,
        sectionNames: reference.body.sections.map((section) => section.name).filter((name) => name),
        programs: reference.body.programs.length
      }
    });
  }

  const folder = mkdtempSync(join(tmpdir(), "toolbox-pe-"));
  for (const entry of PE_FILES) {
    const bytes = await readRemote(entry.url);
    const path = join(folder, `${entry.name}.exe`);
    await writeFile(path, bytes);
    const reference = readPeWithPython(path);
    const file = `${entry.name}.exe`;
    await writeFile(resolve(here, file), bytes);
    fixtures.pe.push({
      name: entry.name,
      file,
      note: entry.note,
      reference
    });
  }

  const machoBytes = await buildMacho();
  const machoReference = parseMacho(machoBytes);
  await writeFile(resolve(here, "program.macho"), machoBytes);
  fixtures.macho.push({
    name: "program",
    file: "program.macho",
    note: "a program that the script built with the compiler of the system",
    reference: {
      bits: machoReference.bits,
      cpu: machoReference.cpu.type,
      filetype: machoReference.filetype,
      commands: machoReference.cmds.filter((command) => command && command.type).map((command) => command.type),
      libraries: machoReference.cmds
        .filter((command) => command.type === "load_dylib")
        .map((command) => command.name)
    }
  });

  await writeFile(resolve(here, "fixtures.json"), `${JSON.stringify(fixtures, null, 2)}\n`, "utf8");
  const expectations = {
    elf: fixtures.elf.length,
    pe: fixtures.pe.length,
    macho: fixtures.macho.length,
    bytes: [fixtures.elf, fixtures.pe, fixtures.macho]
      .flat()
      .reduce((total, entry) => total + statSync(resolve(here, entry.file)).size, 0)
  };
  await writeFile(resolve(here, "expectations.json"), `${JSON.stringify(expectations, null, 2)}\n`, "utf8");
  process.stdout.write(
    `Wrote ${fixtures.elf.length} files of ELF, ${fixtures.pe.length} files of PE, and ${fixtures.macho.length} file of Mach-O.\n`
  );
}

main().catch((error) => {
  process.stderr.write(`${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
