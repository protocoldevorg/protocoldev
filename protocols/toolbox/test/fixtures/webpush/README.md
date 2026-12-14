# Fixtures of the inspector of the push messages of the web

The fixtures hold the test vectors of the two RFCs that describe the push of
the web:

* **RFC 8291** (Web Push Encryption) holds, in its appendix A, every
  intermediate value of the encryption of its example: the salt, the
  authentication secret, the keys of the sender and of the receiver, the
  shared secret, the input keying material, the content encryption key, the
  nonce, the body of the message, and the ciphertext.
* **RFC 8292** (VAPID for Web Push) holds, in its figure 1 and its figure 2,
  the token of its example, the public key that signed it, its header, and its
  claims.

## What the fixtures hold

| File | What it holds |
| --- | --- |
| `fixtures.json` | The vectors of the two RFCs. |
| `expectations.json` | The values that the engine has to find. |
| `gen_webpush.py` | The generator of the fixtures. |

## Where the data comes from

| Source | Licence | What it gives |
| --- | --- | --- |
| [RFC 8291](https://www.rfc-editor.org/rfc/rfc8291.txt) (IETF) | The licence of the RFCs of the IETF | The salt, the authentication secret, the keys, the intermediate values, the body, and the ciphertext of the example of the section 5. |
| [RFC 8292](https://www.rfc-editor.org/rfc/rfc8292.txt) (IETF) | The licence of the RFCs of the IETF | The token of VAPID, the public key of the parameter `k`, the header of the token, and its claims. |

The vectors of the two RFCs were checked against an independent
implementation of the encryption of RFC 8291 before the engine was written:
the shared secret, the input keying material, the content encryption key, the
nonce, and the plaintext all match the appendix A of the RFC.

## The three bugs that the vectors catch

The intermediate values of the appendix A are strict: a single wrong octet in
the derivation of the keys gives a wrong content encryption key, and the
message cannot be decrypted. They caught three mistakes in the first version
of the engine:

* the public keys of the `key_info` of RFC 8291 are in the **uncompressed
  point form** of X9.62, with the octet `0x04` in front of the two
  coordinates;
* the salt of the header is the salt of the second extraction of HKDF, not an
  empty value;
* the padding delimiter of RFC 8188 is the **last non-zero octet** of the
  record and it holds the value 2 on the last record: it is not a length.

## How to regenerate the fixtures

```sh
python3 protocols/toolbox/test/fixtures/webpush/gen_webpush.py
```

The script downloads the two RFCs to `/tmp/rfc8291.txt` and `/tmp/rfc8292.txt`,
reads the vectors over the folded lines of the text, and writes the two files
of the directory.
