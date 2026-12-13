# The fixtures of TPM 2.0

These fixtures come from the **simulator of the reference implementation of TPM 2.0** that the
Trusted Computing Group publishes: [microsoft/ms-tpm-20-ref](https://github.com/microsoft/ms-tpm-20-ref),
under the licence **BSD-2-Clause**. The simulator answers the commands of TPM 2.0 exactly as a
real chip does, so every byte of these files is a byte that a chip sent.

Nothing here is written by hand: the script `gen_tpm.py` drives the simulator over its TCP
interface and writes the answers as they arrive.

## The files

| File | What it holds |
| --- | --- |
| `public.bin` | The `TPM2B_PUBLIC` of the primary key of the owner hierarchy: an RSA-2048 storage key with the attributes of the endorsement key. |
| `name.bin` | The name of that key: the algorithm of the name, then its digest. |
| `qualified-name.bin` | The qualified name of that key. |
| `creation-data.bin` | The `TPMS_CREATION_DATA` of the creation: the selection of the registers, their digest, the locality, and the names of the parent. |
| `creation-hash.bin` | The digest of the creation. |
| `creation-ticket.bin` | The `TPMT_TK_CREATION` of the creation: the tag, the hierarchy, and the digest. |
| `public-read.bin` | The public area that `TPM2_ReadPublic` answers with. |
| `name-read.bin`, `qualified-name.bin` | The names that `TPM2_ReadPublic` answers with. |
| `create-signing.bin` | The whole answer of the creation of the signing key. |
| `pcr-read.bin` | The whole answer of `TPM2_PCR_Read`: the counter of the updates, the selection, and the values. |
| `quote.bin` | The whole answer of `TPM2_Quote`: the `TPM2B_ATTEST`, the signature, and the area of authorization. |
| `files.json` | The list of the files and the handles that the chip gave. |
| `expectations.json` | What the reader must find in them. |

## The commands that the script runs

1. `TPM2_Startup` — the start of the chip.
2. `TPM2_CreatePrimary` with the template of the endorsement key — the answer holds the public
   area, the data of the creation, its digest, the ticket of the creation, and the name.
3. `TPM2_CreatePrimary` with the template of a signing key — the endorsement key is a storage
   key, so it cannot sign a quote.
4. `TPM2_ReadPublic` — the public area, the name, and the qualified name.
5. `TPM2_PCR_Read` — the values of the registers 0, 1, 2, and 7, hashed with SHA-256.
6. `TPM2_Quote` — the signature of those registers, with the extra data
   `the quote of the fixtures`.

The values of the registers, the moduli of the keys, and the counters change at every run: the
tests only check their shape, never their exact value.

## The protocol of the simulator

The simulator serves two ports, and it writes them in the files `platform.port` and
`command.port` of its working directory:

- the **platform port** takes the signals (`TPM_SIGNAL_POWER_ON`, `TPM_SIGNAL_RESET`, …);
- the **command port** takes the commands: `TPM_SEND_COMMAND` (a locality, the length, and the
  command), and `TPM_REMOTE_HANDSHAKE`.

Every exchange of the simulator ends with **four bytes of zero**, after the answer. A reader
that forgets them reads the next answer one step behind.

A command with a session is laid out like this:

```
the tag (TPM_ST_SESSIONS) | the size of the command | the code of the command |
the handles | the size of the area of authorization | the session | the parameters
```

The session holds the handle of the session (usually `TPM_RS_PW`), a nonce, the attributes, and
the HMAC. An answer with sessions carries, between its handles and its parameters, the size of
the parameters.

## The regeneration

The simulator must be built first. The reference implementation needs **OpenSSL 3.0** (the
versions from 3.1 on refuse to build), and the branch of its CMake files for Windows must be
patched for the other systems.

```sh
git clone --depth 1 https://github.com/microsoft/ms-tpm-20-ref.git /tmp/tpmref
cd /tmp/tpmref
cmake -S . -B build -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3.0 -DCMAKE_BUILD_TYPE=Release
cmake --build build --target Simulator -j 4
```

Then, from the root of the repository:

```sh
PROTOCOLDEV_TPM_SIMULATOR=/tmp/tpmref/build/Simulator/Simulator \
  python3 protocols/toolbox/test/fixtures/tpm/gen_tpm.py
```

## The sources and their licences

| Source | Licence | What it gives |
| --- | --- | --- |
| [microsoft/ms-tpm-20-ref](https://github.com/microsoft/ms-tpm-20-ref) | BSD-2-Clause | The simulator of TPM 2.0 and the structures of the specification. |
| The Trusted Computing Group, *Trusted Platform Module Library Specification*, revision 1.59 | The specification of the Trusted Computing Group | The order of the fields of the structures. |

The structures of the specification are read from the headers of the reference implementation
(`TPMCmd/tpm/include/public/TpmTypes.h` and `TPMCmd/tpm/src/support/Marshal.c`), which carry the
same licence.
