# SSH test fixtures

The fixtures were produced with the system OpenSSH tools (`ssh-keygen`,
OpenSSH 10.0p2) and with a real client handshake, so the decoder is checked
against artefacts that OpenSSH itself emits.

| File | Content |
| --- | --- |
| `user-cert.pub` | User certificate (`ssh-ed25519-cert-v01@openssh.com`) signed by the test CA with the key id `protocoldev-test`, serial `12345`, the principal `alice@example.com` and the extensions `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-pty` and `permit-user-rc`. |
| `host-cert.pub` | Host certificate signed by the same CA with the key id `protocoldev-host`, serial `54321` and the principal `host.example.com`. |
| `id_rsa.pub` | RSA-3072 public key with the comment `bob@example.com`. |
| `id_ecdsa.pub` | ECDSA (`ecdsa-sha2-nistp256`) public key with the comment `carol@example.com`. |
| `client-kexinit.b64` | The KEXINIT packet that the local OpenSSH client sent during a handshake against a stub server (1568 bytes, message type 20). |
| `client-stream.b64` | The same capture including the `SSH-2.0-OpenSSH_10.0` version banner. |

The fingerprints in the fixtures were cross-checked with `ssh-keygen -lf`:

| Key | `ssh-keygen -lf` |
| --- | --- |
| `user-cert.pub` | `SHA256:vDnmmTdSTOV/QxvyT6PCKPDsQ/Rg/iOp2Ltu8Wm+Jz8` |
| `host-cert.pub` | `SHA256:iwPCjGY4auVoru3VqV2LfsqqqjCpBvwvbwUs6gNxRjg` |
| `id_rsa.pub` | `SHA256:b4gHHE/1LU3ht3J8jM/HaOhaG9HaZYaed0HpM3YTqvw` |
| `id_ecdsa.pub` | `SHA256:/F2tvvVgAFQxT9fXw+/Be5RKtksa1Bzg6aV1o65JbDg` |

The certificate fixtures only contain public material; the matching private
keys were generated in a temporary directory and are not part of the
repository.
