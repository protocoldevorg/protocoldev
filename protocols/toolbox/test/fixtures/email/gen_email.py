"""Generate email authentication fixtures with dkimpy (Apache-2.0).

The script produces a message with a real DKIM-Signature and a real ARC chain
so the ProtocolDev toolbox inspector is exercised against artefacts that a
mailing system would emit.

Requirements:

    python3 -m pip install --target /tmp/dkimpy dkimpy authres

The generated messages are written to ``out/``. The RSA key pairs stay in
``keys/`` and are never committed; only the public key records are part of the
repository.
"""

import os
import subprocess
import sys

sys.path.insert(0, "/tmp/dkimpy")

import dkim  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
KEYS = os.path.join(HERE, "keys")
os.makedirs(OUT, exist_ok=True)
os.makedirs(KEYS, exist_ok=True)

DOMAIN = "example.com"
SELECTOR = "mail"
ARC_DOMAIN = "forwarder.example.net"
ARC_SELECTOR = "arc"


def generate_key(path: str) -> bytes:
    """Create an RSA key with openssl and return the PEM bytes."""
    subprocess.run(
        ["openssl", "genrsa", "-out", path, "2048"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    with open(path, "rb") as handle:
        return handle.read()


def public_key_record(path: str) -> str:
    """Return the DKIM DNS record for a private key file."""
    der = subprocess.run(
        ["openssl", "rsa", "-in", path, "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    ).stdout
    import base64

    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode("ascii")


def base_message() -> bytes:
    return b"""Return-Path: <alice@example.com>
Received: from mx1.example.com (mx1.example.com [203.0.113.10])
\tby mail.example.net with ESMTPS id abc123
\tfor <bob@example.org>; Mon, 08 Dec 2025 09:15:22 +0000
Received: from mail.example.com (mail.example.com [203.0.113.25])
\tby mx1.example.com with ESMTPS id def456
\tfor <bob@example.org>; Mon, 08 Dec 2025 09:15:20 +0000
Authentication-Results: mx1.example.com;
\tdkim=pass header.i=@example.com header.s=mail;
\tspf=pass smtp.mailfrom=alice@example.com;
\tdmarc=pass header.from=example.com
Authentication-Results: forwarder.example.net;
\tspf=pass smtp.mailfrom=alice@example.com;
\tdkim=pass header.i=@example.com
From: Alice Example <alice@example.com>
To: Bob Example <bob@example.org>
Subject: Quarterly report
Date: Mon, 08 Dec 2025 09:15:20 +0000
Message-ID: <20251208091520.12345@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Hello Bob,

The quarterly report is attached in the next message.

Alice
"""


def main() -> int:
    dkim_key_path = os.path.join(KEYS, "dkim.pem")
    arc_key_path = os.path.join(KEYS, "arc.pem")
    privkey = generate_key(dkim_key_path)
    arc_privkey = generate_key(arc_key_path)

    message = base_message()
    signature = dkim.sign(
        message,
        SELECTOR.encode(),
        DOMAIN.encode(),
        privkey,
        canonicalize=(b"relaxed", b"relaxed"),
        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"],
    )
    signed = signature + message

    arc_headers = dkim.arc_sign(
        signed,
        ARC_SELECTOR.encode(),
        ARC_DOMAIN.encode(),
        arc_privkey,
        b"forwarder.example.net",
        dkim.CV_None,
    )
    arc_message = b"".join(arc_headers) + signed

    with open(os.path.join(OUT, "signed.eml"), "wb") as handle:
        handle.write(arc_message)
    print(f"signed.eml: {len(arc_message)} bytes")

    with open(os.path.join(OUT, "dkim-key.txt"), "w") as handle:
        handle.write(public_key_record(dkim_key_path) + "\n")
    with open(os.path.join(OUT, "arc-key.txt"), "w") as handle:
        handle.write(public_key_record(arc_key_path) + "\n")

    # A tampered copy: the body changes after the signature was created.
    tampered = arc_message.replace(b"The quarterly report is attached", b"The quarterly report was attached")
    with open(os.path.join(OUT, "tampered.eml"), "wb") as handle:
        handle.write(tampered)
    print(f"tampered.eml: {len(tampered)} bytes")

    # A message whose ARC chain is broken: the seal of instance 1 is removed.
    lines = arc_message.split(b"\r\n")
    kept = [line for line in lines if not line.startswith(b"ARC-Seal: i=1")]
    broken = b"\r\n".join(kept)
    with open(os.path.join(OUT, "broken-arc.eml"), "wb") as handle:
        handle.write(broken)
    print(f"broken-arc.eml: {len(broken)} bytes")

    # A message signed with the body length tag, so only the first bytes of
    # the body are covered by the signature.
    length_signature = dkim.sign(
        message,
        SELECTOR.encode(),
        DOMAIN.encode(),
        privkey,
        canonicalize=(b"relaxed", b"relaxed"),
        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"],
        length=True,
    )
    length_message = length_signature + message
    with open(os.path.join(OUT, "length.eml"), "wb") as handle:
        handle.write(length_message)
    print(f"length.eml: {len(length_message)} bytes")

    # A multipart message with a text part and a base64 attachment.
    multipart = b"""From: Alice Example <alice@example.com>
To: Bob Example <bob@example.org>
Subject: Quarterly report with attachment
Date: Mon, 08 Dec 2025 09:15:20 +0000
Message-ID: <20251208091521.12346@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="=_outer_"

--=_outer_
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit

Hello Bob,

Please find the quarterly report attached.

--=_outer_
Content-Type: application/pdf; name="report.pdf"
Content-Disposition: attachment; filename="report.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJSVFT0YK

--=_outer_--
"""
    with open(os.path.join(OUT, "multipart.eml"), "wb") as handle:
        handle.write(multipart)
    print(f"multipart.eml: {len(multipart)} bytes")

    return 0


if __name__ == "__main__":
    sys.exit(main())
