# Email authentication test fixtures

The fixtures were produced with [dkimpy](https://dkimpy.readthedocs.io/)
(Apache-2.0), so the inspector is checked against messages that a real DKIM
implementation signs. The generator script is stored in `gen_email.py`.

| File | Content |
| --- | --- |
| `signed.eml` | A message from `alice@example.com` with a DKIM-Signature (`d=example.com`, `s=mail`, `c=relaxed/relaxed`, `a=rsa-sha256`) and one ARC set (`i=1`, `d=forwarder.example.net`, `s=arc`, `cv=none`) added by a forwarder. |
| `tampered.eml` | The same message with one word changed in the body after it was signed. |
| `broken-arc.eml` | The same message with the `ARC-Seal` header removed. |
| `multipart.eml` | A small multipart message with a base64 encoded attachment. |
| `length.eml` | A message signed with the `l=78` body length tag, so only the first 78 bytes of the body are covered by the signature. |
| `dkim-key.txt` | The DNS record of the DKIM signing key (`mail._domainkey.example.com`). |
| `arc-key.txt` | The DNS record of the ARC sealing key (`arc._domainkey.forwarder.example.net`). |

The expected values were taken from dkimpy itself:

| Check | dkimpy | Inspector |
| --- | --- | --- |
| DKIM body hash of `signed.eml` | `wgVKbZ3Y3SRm5ddI4iRnHvmpEbIGKtb15IYb7XR3VJ0=` | same |
| DKIM header hash of `signed.eml` | `iHTVq4SJlHoE1oKIIYE7G0O7YdHC+CTH/ZfJEz4YXgQ=` | same |
| ARC set hash of instance 1 | `gJ8NX8kQ7jVSPfA1Yn28bTi7LI9TfvujY6YmM3VtinA=` | same |
| `dkim.verify()` on `signed.eml` | `True` | signature valid |
| `dkim.verify()` on `length.eml` | `True` | signature valid, body length applied |
| `dkim.ARC.verify()` on `signed.eml` | `pass` | seal and message signature valid |

The body hash of the tampered copy no longer matches, and the broken copy is
missing its `ARC-Seal`, which the inspector reports as a chain problem.

The fixtures only contain public material. The RSA key pairs were generated in
a temporary directory and are not part of the repository.
