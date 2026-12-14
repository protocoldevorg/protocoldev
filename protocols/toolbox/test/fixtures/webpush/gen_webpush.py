#!/usr/bin/env python3
"""Builds the fixtures of the inspector of the push messages of the web.

The fixtures hold the test vectors of the two RFCs of the push of the web:

* **RFC 8291** (Web Push Encryption) holds, in its appendix A, every
  intermediate value of the encryption of its example: the salt, the
  authentication secret, the keys of the sender and of the receiver, the
  shared secret, the input keying material, the content encryption key, the
  nonce, the header of the body, the ciphertext, and the plaintext.
* **RFC 8292** (VAPID for Web Push) holds, in its figure 2, the token of its
  example, its header, its claims, and the JSON web key of the key that signed
  it.

The script writes:

* ``fixtures.json``: the vectors of the two RFCs;
* ``expectations.json``: the values that the engine has to find.

To regenerate the fixtures:

    python3 protocols/toolbox/test/fixtures/webpush/gen_webpush.py
"""

import json
import os
import re
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
RFC_8291 = "https://www.rfc-editor.org/rfc/rfc8291.txt"
RFC_8292 = "https://www.rfc-editor.org/rfc/rfc8292.txt"


def fetch(url, path):
    if not os.path.exists(path):
        urllib.request.urlretrieve(url, path)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def base64url(value):
    import base64

    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def decode_base64url(value):
    import base64

    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def vectors_8291():
    """Reads the intermediate values of the appendix A of RFC 8291."""
    text = fetch(RFC_8291, "/tmp/rfc8291.txt")
    appendix = text[text.rindex("Appendix A.  Intermediate Values for Encryption") :]

    def value(label):
        """Reads the value that follows the label, over the folded lines."""
        index = appendix.find(label)
        if index < 0:
            raise SystemExit(f"The RFC does not hold the value {label}.")
        rest = appendix[index + len(label) :]
        if not rest.startswith(":"):
            raise SystemExit(f"The label {label} does not end with a colon.")
        rest = rest[1:]
        parts = []
        for line in rest.split("\n"):
            text = line.strip()
            if not text:
                if parts:
                    break
                continue
            if not re.fullmatch(r"[A-Za-z0-9+/=_ -]+", text):
                break
            parts.append(text.replace(" ", ""))
        if not parts:
            raise SystemExit(f"The RFC does not hold the value {label}.")
        return "".join(parts)

    sender_public = value("Application server public key (as_public)")
    sender_private = value("Application server private key (as_private)")
    receiver_public = value("User agent public key (ua_public)")
    receiver_private = value("User agent private key (ua_private)")

    # The body of the example of the section 5, over the folded lines.
    section = text[text.rindex("5.  Push Message Encryption Example") : text.rindex("6.  IANA Considerations")]
    lines = section.split("\n")
    start = next(
        index for index, line in enumerate(lines) if line.strip().startswith("Content-Encoding: aes128gcm")
    )
    parts = []
    for line in lines[start + 1 :]:
        text = line.strip()
        if not text:
            if parts:
                break
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/=_ -]+", text):
            break
        parts.append(text)
    body = "".join(parts)

    plaintext = value("Plaintext")
    return {
        "plaintext": plaintext,
        "plaintextText": decode_base64url(plaintext).decode("utf-8", "replace"),
        "senderPublic": sender_public,
        "senderPrivate": sender_private,
        "receiverPublic": receiver_public,
        "receiverPrivate": receiver_private,
        "salt": value("Salt"),
        "authSecret": value("Authentication secret (auth_secret)"),
        "ecdhSecret": value("Shared ECDH secret (ecdh_secret)"),
        "prkKey": value("Pseudorandom key (PRK) for key combining (PRK_key)"),
        "inputKeyingMaterial": value("Input keying material for content encryption key derivation (IKM)"),
        "contentEncryptionKey": value("Content encryption key (CEK)"),
        "nonce": value("Nonce (NONCE)"),
        "body": body,
        "ciphertext": ciphertext_of(appendix)
    }


def ciphertext_of(appendix):
    """Reads the ciphertext of the appendix A of RFC 8291."""
    index = appendix.find("which emits ciphertext")
    rest = appendix[index:]
    rest = rest[rest.index(":") + 1 :]
    parts = []
    for line in rest.split("\n"):
        text = line.strip()
        if not text:
            if parts:
                break
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/=_ -]+", text):
            break
        parts.append(text.replace(" ", ""))
    return "".join(parts)


def vectors_8292():
    """Reads the example of the token of VAPID of RFC 8292."""
    text = fetch(RFC_8292, "/tmp/rfc8292.txt")
    section = text[text.rindex("POST /p/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV HTTP/1.1") :]
    def folded(name):
        """Reads the value of a parameter, over the folded lines of the RFC."""
        index = section.index(name)
        rest = section[index + len(name) :]
        parts = []
        for line in rest.split("\n"):
            text = line.strip()
            if not text:
                if parts:
                    break
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", text):
                # The last line of the parameter holds the comma that separates it.
                if text.endswith(",") and re.fullmatch(r"[A-Za-z0-9_.-]+,", text):
                    parts.append(text[:-1])
                    break
                break
            parts.append(text)
        return "".join(parts)

    token = folded("t=")
    key = folded("k=")
    header = json.loads(decode_base64url(token.split(".")[0]).decode("utf-8"))
    claims = json.loads(decode_base64url(token.split(".")[1]).decode("utf-8"))
    return {
        "token": token,
        "publicKey": key,
        "header": header,
        "claims": claims,
        "expiration": claims["exp"],
        "expirationIso": "2016-01-23T04:36:08Z"
    }


def main():
    encryption = vectors_8291()
    vapid = vectors_8292()
    fixtures = {"encryption": encryption, "vapid": vapid}
    expectations = {
        "encryption": {
            "plaintextText": encryption["plaintextText"],
            "salt": encryption["salt"],
            "recordSize": 4096,
            "senderPublic": encryption["senderPublic"],
            "receiverPublic": encryption["receiverPublic"],
            "ciphertextBytes": len(decode_base64url(encryption["body"])) - 16 - 65 - 21,
        },
        "vapid": {
            "audience": vapid["claims"]["aud"],
            "subject": vapid["claims"]["sub"],
            "expiration": vapid["expiration"],
            "algorithm": vapid["header"]["alg"],
        },
    }
    with open(os.path.join(HERE, "fixtures.json"), "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=1)
        handle.write("\n")
    with open(os.path.join(HERE, "expectations.json"), "w", encoding="utf-8") as handle:
        json.dump(expectations, handle, indent=1)
        handle.write("\n")
    print("The vectors of RFC 8291 and of RFC 8292 were written.")


if __name__ == "__main__":
    main()
