# Fixtures of the inspector of the executables

The folder holds the files that the inspector of the executables reads, and
the readings of the reference implementations that the test suite compares
with.

## The files

| File | Where it comes from | What it holds |
| --- | --- | --- |
| `sample-exe64.elf` | the test data of `pyelftools` | a program of 64 bits for x86-64, with 42 sections |
| `lib_versioned64.so.elf` | the test data of `pyelftools` | a shared library with versioned symbols and with the libraries that it needs |
| `aarch64_be_gnu_hash.so.elf` | the test data of `pyelftools` | a library of AArch64 that stores its numbers in the other order |
| `simple_gcc.elf.mips` | the test data of `pyelftools` | a program of 32 bits for MIPS |
| `well_formed_import.exe.bin` | the test data of `goblin` | a program of PE for x86-64 that imports a function of the kernel |
| `has_res_full_version_and_manifest.exe.bin` | the test data of `goblin` | a program of PE that carries resources and a manifest |
| `debug_directories-msvc.exe.bin` | the test data of `goblin` | a program of PE that carries the directory of the debugging, and the path of its symbols |
| the program of Mach-O | built by the generator script | a program that links with a library of the system, and that carries the signature of the code |

## The licences

The test data of `pyelftools` is in the public domain, and the project
dedicates its work to the public domain. The test data of `goblin` is under
the MIT licence. The file of Mach-O was built by the generator script from a
source that the script itself writes, so it carries no licence of a third
party.

## The reference readings

Every file was read a second time by another implementation:

- the package `elfy` (MIT) read the files of ELF,
- the package `pefile` (MIT) read the files of PE,
- the package `macho` (MIT) read the file of Mach-O.

The readings are stored in `fixtures.json`, next to the files, and the test
suite compares the inspector with them field by field.

## The generator

```bash
cd protocols/toolbox/test/fixtures/executable
node gen_executable.mjs
```

The script needs the network to fetch the test data, the compiler of the
system to build the file of Mach-O, and the packages `elfy` and `macho`. The
reference of the files of PE is read with the package `pefile` of Python:

```bash
pip3 install --user pefile
```

The script writes `fixtures.json` and `expectations.json`.
