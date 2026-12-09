# SAML test fixtures

The fixtures were produced with [samlify](https://github.com/tuomassalo/samlify)
(MIT) and [xml-crypto](https://github.com/node-saml/xml-crypto) (MIT), so the
inspector is checked against messages that real SAML implementations emit. The
generator script is stored as `gen_saml.cjs`.

| File | Content |
| --- | --- |
| `response-post.xml` | A SAML 2.0 response from `https://idp.example.com/metadata` to `https://sp.example.com/acs`. Both the response and the assertion carry an enveloped RSA-SHA256 signature. The assertion holds the subject `alice@example.com`, the authentication statement, and the attributes `alice`, `alice@example.com`, `Alice Example`, and the roles `engineering` and `security`. |
| `response-post.b64` | The same response encoded for the HTTP-POST binding. |
| `response-unsigned.xml` | The same response with the assertion signature removed and the response signed again, so the response signature stays valid. |
| `response-tampered.xml` | The signed response with the attribute value `engineering` changed after the signatures were created. |
| `response-expired.xml` | The same response with the validity window moved one year into the past before it was signed, so the signatures are valid but the assertion has expired. |
| `request-redirect.txt` | A complete HTTP-Redirect binding URL with the deflated `SAMLRequest` and the `RelayState`. |
| `logout-redirect.txt` | A HTTP-Redirect binding URL with a deflated `LogoutRequest`. |
| `idp-cert.pem` | The self-signed certificate of the test identity provider, used to sign the fixtures and to verify the signatures. |

The expected results were confirmed with the reference implementations:

| Check | Result |
| --- | --- |
| `response-post.xml` response signature | valid |
| `response-post.xml` assertion signature | valid |
| `response-tampered.xml` signatures | invalid |
| `response-unsigned.xml` assertion signature | missing |
| `response-expired.xml` signatures | valid, but the assertion expired |
| `request-redirect.txt` | `AuthnRequest` issued by `https://sp.example.com/metadata` |

The fixture only contains public material and a test certificate. The matching
private key was generated in a temporary directory and is not part of the
repository.
