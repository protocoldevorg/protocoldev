"""A small client of the simulator of the reference implementation of TPM 2.0.

The simulator of the Trusted Computing Group listens on a socket and speaks a
simple protocol: a number of four bytes that says what the client wants (the
power signals, or the sending of a command), then the command itself. The
commands are the commands of TPM 2.0, with their header and their
parameters, exactly as the specification writes them.

The client runs the commands that the fixtures of the toolbox need:

* ``TPM2_Startup`` — the start of the TPM;
* ``TPM2_CreatePrimary`` — the creation of the primary key of the
  endorsement hierarchy, which answers with a ``TPM2B_PUBLIC``;
* ``TPM2_ReadPublic`` — the reading of the public area of that key;
* ``TPM2_Quote`` — the signing of the selected PCR, which answers with a
  ``TPM2B_ATTEST`` that holds a ``TPMS_ATTEST``.
"""

import os
import socket
import struct
import subprocess
import time
from pathlib import Path

TPM_SIGNAL_POWER_ON = 1
TPM_SIGNAL_POWER_OFF = 2
TPM_SEND_COMMAND = 8
TPM_REMOTE_HANDSHAKE = 15
TPM_SIGNAL_RESET = 17

TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002

TPM_CC_STARTUP = 0x0144
TPM_CC_CREATE_PRIMARY = 0x0131
TPM_CC_READ_PUBLIC = 0x0173
TPM_CC_QUOTE = 0x0158
TPM_CC_PCR_READ = 0x017E
TPM_CC_GET_CAPABILITY = 0x017A
TPM_CC_CREATE = 0x0153

TPM_ALG_RSA = 0x0001
TPM_ALG_AES = 0x0006
TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA256 = 0x000B
TPM_ALG_SHA384 = 0x000C
TPM_ALG_SHA512 = 0x000D
TPM_ALG_NULL = 0x0010
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016
TPM_ALG_ECC = 0x0023
TPM_ALG_KEYEDHASH = 0x0008

TPM_RH_OWNER = 0x40000001
TPM_RH_NULL = 0x40000007
TPM_RS_PW = 0x40000009

TPM_RC_SUCCESS = 0x000


class Simulator:
    """The simulator of the reference implementation."""

    def __init__(self, binary: str, port: int = 2321, workdir: str = "/tmp/tpmsim"):
        self.binary = binary
        self.port = port
        self.workdir = Path(workdir)
        self.process = None
        self.socket = None

    def start(self):
        self.workdir.mkdir(parents=True, exist_ok=True)
        # The simulator writes its state of the NV in the working directory.
        os.chdir(self.workdir)
        for name in ("platform.port", "command.port", "NVChip"):
            path = self.workdir / name
            if path.exists():
                path.unlink()
        self.process = subprocess.Popen(
            [self.binary, str(self.port)],
            stdout=open("/tmp/tpm-simulator.log", "w"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 20
        platform_port = command_port = None
        while time.time() < deadline and not (platform_port and command_port):
            try:
                platform_port = int((self.workdir / "platform.port").read_text().strip())
                command_port = int((self.workdir / "command.port").read_text().strip())
            except (OSError, ValueError):
                time.sleep(0.2)
        if not platform_port or not command_port:
            raise RuntimeError("The simulator did not open its ports.")
        # The simulator serves the signals on one port and the commands on
        # another one.
        self.platform = socket.create_connection(("127.0.0.1", platform_port), timeout=10)
        self.socket = socket.create_connection(("127.0.0.1", command_port), timeout=10)
        # The handshake tells the simulator the version of the protocol; the
        # simulator answers with its version, its flags, and the end of the
        # exchange.
        self.socket.sendall(struct.pack(">I", TPM_REMOTE_HANDSHAKE) + struct.pack(">I", 1))
        self.server_version, self.server_flags = struct.unpack(">II", self._read_exact(8))
        self._read_exact(4)

    def stop(self):
        if self.socket:
            self.socket.close()
            self.socket = None
        if getattr(self, "platform", None):
            self.platform.close()
            self.platform = None
        if self.process:
            self.process.terminate()
            self.process.wait(timeout=10)
            self.process = None

    def _read_exact(self, count: int) -> bytes:
        data = b""
        while len(data) < count:
            chunk = self.socket.recv(count - len(data))
            if not chunk:
                raise RuntimeError("The simulator closed the connection.")
            data += chunk
        return data

    def _read_var_bytes(self) -> bytes:
        """Reads the bytes that the simulator sends with their length, and the
        four bytes that close every exchange of the simulator."""
        length = struct.unpack(">I", self._read_exact(4))[0]
        data = self._read_exact(length)
        # Every exchange of the simulator ends with a number of four bytes.
        self._read_exact(4)
        return data

    def signal(self, signal: int):
        self.platform.sendall(struct.pack(">I", signal))
        # Every exchange of the simulator ends with a number of four bytes.
        self.platform.recv(4)

    def raw(self, command: bytes) -> bytes:
        """Sends a command that is already encoded and returns the answer."""
        self.socket.sendall(
            struct.pack(">I", TPM_SEND_COMMAND) + bytes([0]) + struct.pack(">I", len(command)) + command
        )
        response = self._read_var_bytes()
        if len(response) < 10:
            raise RuntimeError(f"The answer of the simulator is too short: {response.hex()}")
        tag, size, code_response = struct.unpack(">HII", response[:10])
        if code_response != TPM_RC_SUCCESS:
            raise RuntimeError(
                f"The command failed with the code 0x{code_response:08x}; the answer was {response.hex()}"
            )
        return response

    def command(self, code: int, parameters: bytes = b"", handles: bytes = b"") -> bytes:
        """Sends a command without sessions and returns the body of the answer."""
        body = handles + parameters
        header = struct.pack(">H", TPM_ST_NO_SESSIONS) + struct.pack(">I", len(body) + 10) + struct.pack(">I", code)
        command = header + body
        self.socket.sendall(
            struct.pack(">I", TPM_SEND_COMMAND) + bytes([0]) + struct.pack(">I", len(command)) + command
        )
        response = self._read_var_bytes()
        tag, size, code_response = struct.unpack(">HII", response[:10])
        if code_response != TPM_RC_SUCCESS:
            raise RuntimeError(
                f"The command failed with the code 0x{code_response:08x}; the answer was {response.hex()}"
            )
        return response[10:]


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def tpm2b(data: bytes) -> bytes:
    return u16(len(data)) + data


def public_area_rsa(
    exponent: int = 0,
    modulus: bytes = b"",
    attributes: int = 0x00030072,
    symmetric: bytes = b"",
    scheme: bytes = b"",
) -> bytes:
    """A TPMT_PUBLIC of an RSA key with the given exponent and modulus.

    The attributes and the symmetric details have their default values, but the
    template of the endorsement key needs a symmetric algorithm, because it is
    a storage key."""
    # TPM_ALG_RSA
    type = u16(TPM_ALG_RSA)
    # The name algorithm
    name_alg = u16(TPM_ALG_SHA256)
    # The attributes: fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth |
    # noDA | restricted | decrypt | sign
    attributes_bytes = u32(attributes)
    # The empty authentication policy
    auth_policy = tpm2b(b"")
    # TPMS_RSA_PARMS: the symmetric details, the scheme (TPM_ALG_NULL), the key
    # bits, and the exponent
    symmetric_bytes = symmetric if symmetric else u16(TPM_ALG_NULL)
    scheme_bytes = scheme if scheme else u16(TPM_ALG_NULL)
    key_bits = u16(2048)
    exponent_value = u32(exponent)
    unique = tpm2b(modulus)
    return (
        type
        + name_alg
        + attributes_bytes
        + auth_policy
        + symmetric_bytes
        + scheme_bytes
        + key_bits
        + exponent_value
        + unique
    )
