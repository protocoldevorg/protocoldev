"""Captures the structures of TPM 2.0 from the simulator of the reference implementation.

The Trusted Computing Group publishes the reference implementation of TPM 2.0
(`ms-tpm-20-ref`, BSD-2-Clause). Its simulator answers the commands of TPM 2.0
exactly as a real chip does, so the structures that the toolbox reads are the
structures that a chip sends.

The script runs the commands that the fixtures need:

* ``TPM2_Startup`` — the start of the chip;
* ``TPM2_CreatePrimary`` — the creation of the primary key of the
  endorsement hierarchy, which answers with a ``TPM2B_PUBLIC``, the data of
  the creation, its digest, and the name of the key;
* ``TPM2_ReadPublic`` — the reading of the public area of that key, with its
  name and its qualified name;
* ``TPM2_PCR_Read`` — the values of the selected PCR;
* ``TPM2_Quote`` — the signing of the selected PCR, which answers with a
  ``TPM2B_ATTEST`` that holds a ``TPMS_ATTEST`` and the signature.

It writes the raw bytes of every answer, so that the inspector of the toolbox
reads exactly what the chip sent.

The simulator must be built first; see the README of the fixtures.
"""

import json
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tpmclient import (  # noqa: E402
    Simulator,
    TPM_ALG_AES,
    TPM_ALG_NULL,
    TPM_ALG_RSA,
    TPM_ALG_SHA256,
    TPM_CC_CREATE_PRIMARY,
    TPM_CC_PCR_READ,
    TPM_CC_QUOTE,
    TPM_CC_READ_PUBLIC,
    TPM_CC_STARTUP,
    TPM_RH_OWNER,
    TPM_RS_PW,
    TPM_ST_NO_SESSIONS,
    TPM_ST_SESSIONS,
    public_area_rsa,
    tpm2b,
    u16,
    u32,
)

HERE = Path(__file__).resolve().parent
SIMULATOR = os.environ.get("PROTOCOLDEV_TPM_SIMULATOR", "/tmp/tpmref/build/Simulator/Simulator")
PORT = int(os.environ.get("PROTOCOLDEV_TPM_PORT", "2321"))

# The attributes of the endorsement key: the key is created by the
# endorsement hierarchy, it is a storage key, and it never leaves the chip.
EK_ATTRIBUTES = 0x00030072
# The attributes of the signing key: it signs the attestations, and it is not
# restricted, so that it can sign a quote.
SIGNING_ATTRIBUTES = 0x00040472
# The scheme of the signing key: RSASSA with SHA-256.
SIGNING_SCHEME = u16(0x0014) + u16(TPM_ALG_SHA256)
# The symmetric algorithm of a storage key: AES-128 in the CFB mode.
SYMMETRIC_AES_128_CFB = u16(TPM_ALG_AES) + u16(128) + u16(0x0043)
# The selection of the PCR 0, 1, 2, and 7, hashed with SHA-256.
PCR_SELECTION = (
    u32(1)
    + u16(TPM_ALG_SHA256)
    + bytes([3])
    + bytes([0b10000111, 0b00000000, 0b00000000])
)


def password_session() -> bytes:
    """The area of the authorization of a session with a password: its size,
    the handle of the session, an empty nonce, the attributes, and an empty
    HMAC."""
    session = u32(TPM_RS_PW) + tpm2b(b"") + bytes([0x01]) + tpm2b(b"")
    return u32(len(session)) + session


def command(code: int, handles: bytes = b"", parameters: bytes = b"") -> bytes:
    """A command without a session: the header, the handles, and the
    parameters."""
    body = handles + parameters
    header = struct.pack(">H", TPM_ST_NO_SESSIONS) + struct.pack(">I", len(body) + 10) + struct.pack(">I", code)
    return header + body


def command_with_session(code: int, handles: bytes, parameters: bytes, session: bytes) -> bytes:
    """A command with an authorization session: the header, the handles, the
    authorization area, and the parameters."""
    body = handles + session + parameters
    header = struct.pack(">H", TPM_ST_SESSIONS) + struct.pack(">I", len(body) + 10) + struct.pack(">I", code)
    return header + body


def read_u16(data: bytes, offset: int):
    return struct.unpack_from(">H", data, offset)[0], offset + 2


def read_u32(data: bytes, offset: int):
    return struct.unpack_from(">I", data, offset)[0], offset + 4


def read_tpm2b(data: bytes, offset: int):
    size, offset = read_u16(data, offset)
    return data[offset : offset + size], offset + size


def start_of_parameters(data: bytes, handles: int):
    """The offset of the parameters of an answer: after the header and the
    handles, an answer with sessions carries the size of the parameters."""
    tag = struct.unpack_from(">H", data, 0)[0]
    offset = 10 + 4 * handles
    if tag == TPM_ST_SESSIONS:
        offset += 4
    return offset


def main() -> None:
    simulator = Simulator(SIMULATOR, port=PORT, workdir="/tmp/protocoldev-tpm-sim")
    simulator.start()
    try:
        simulator.signal(1)  # TPM_SIGNAL_POWER_ON
        simulator.command(TPM_CC_STARTUP, parameters=u16(0x0000))

        # The creation of the primary key of the endorsement hierarchy.
        sensitive = tpm2b(tpm2b(b"") + tpm2b(b""))
        template = tpm2b(
            public_area_rsa(
                attributes=EK_ATTRIBUTES,
                symmetric=SYMMETRIC_AES_128_CFB,
            )
        )
        outside = tpm2b(b"")
        creation_pcr = u32(0)
        create = simulator.raw(
            command_with_session(
                TPM_CC_CREATE_PRIMARY,
                u32(TPM_RH_OWNER),
                sensitive + template + outside + creation_pcr,
                password_session(),
            )
        )
        # The answer of TPM2_CreatePrimary: the handle of the key, the
        # public area, the data of the creation, its digest, the ticket of the
        # creation, and the name of the key.
        # The handle of the key comes after the header of the answer.
        handle, offset = read_u32(create, 10)
        offset = start_of_parameters(create, 1)
        public, offset = read_tpm2b(create, offset)
        creation_data, offset = read_tpm2b(create, offset)
        creation_hash, offset = read_tpm2b(create, offset)
        # The ticket of the creation is a TPMT_TK_CREATION: a tag, a
        # hierarchy, and a digest. It does not carry a size.
        ticket_tag = struct.unpack_from(">H", create, offset)[0]
        ticket_hierarchy = struct.unpack_from(">I", create, offset + 2)[0]
        ticket_digest, offset = read_tpm2b(create, offset + 6)
        # The ticket takes the tag, the hierarchy, and the digest with its
        # size.
        creation_ticket = create[offset - len(ticket_digest) - 8 : offset]
        name, offset = read_tpm2b(create, offset)

        # The creation of a signing key, which signs the quote. The
        # endorsement key is a storage key, so it cannot sign.
        signing_template = tpm2b(
            public_area_rsa(
                attributes=SIGNING_ATTRIBUTES,
                symmetric=u16(TPM_ALG_NULL),
                scheme=SIGNING_SCHEME,
            )
        )
        create_signing = simulator.raw(
            command_with_session(
                TPM_CC_CREATE_PRIMARY,
                u32(TPM_RH_OWNER),
                sensitive + signing_template + outside + creation_pcr,
                password_session(),
            )
        )
        signing_handle, _ = read_u32(create_signing, 10)

        # The reading of the public area of that key.
        read_public = simulator.raw(command(TPM_CC_READ_PUBLIC, u32(handle)))
        offset = start_of_parameters(read_public, 0)
        public_again, offset = read_tpm2b(read_public, offset)
        name_again, offset = read_tpm2b(read_public, offset)
        qualified_name, offset = read_tpm2b(read_public, offset)

        # The values of the PCR 0, 1, 2, and 7.
        pcr = simulator.raw(command(TPM_CC_PCR_READ, b"", PCR_SELECTION))

        # The signature of the selected PCR.
        qualifying = tpm2b(b"the quote of the fixtures")
        scheme = u16(TPM_ALG_NULL)
        quote = simulator.raw(
            command_with_session(
                TPM_CC_QUOTE,
                u32(signing_handle),
                qualifying + scheme + PCR_SELECTION,
                password_session(),
            )
        )
    finally:
        simulator.stop()

    files = {
        "public.bin": public,
        "name.bin": name,
        "creation-data.bin": creation_data,
        "creation-hash.bin": creation_hash,
        "creation-ticket.bin": creation_ticket,
        "public-read.bin": public_again,
        "name-read.bin": name_again,
        "qualified-name.bin": qualified_name,
        "pcr-read.bin": pcr,
        "quote.bin": quote,
        "create-signing.bin": create_signing,
    }
    for name_of_file, data in files.items():
        (HERE / name_of_file).write_bytes(data)

    manifest = {
        "files": sorted(files),
        "handle": f"0x{handle:08x}",
        "signingHandle": f"0x{signing_handle:08x}",
        "qualifyingData": "the quote of the fixtures",
        "pcrs": [0, 1, 2, 7],
    }
    (HERE / "files.json").write_text(json.dumps(manifest, indent=1))
    print(
        "Captured the structures of TPM 2.0: "
        f"a public area of {len(public)} bytes, "
        f"a name of {len(name)} bytes, "
        f"the values of the PCR ({len(pcr)} bytes), "
        f"and a quote of {len(quote)} bytes."
    )


if __name__ == "__main__":
    main()
