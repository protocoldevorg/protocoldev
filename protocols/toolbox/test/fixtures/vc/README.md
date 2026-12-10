# OpenID4VCI and OpenID4VP fixtures

`fixtures.json` holds the values that the simulator of the toolbox inspects.
The DPoP proof is signed by the `oauth4webapi` package (MIT), the reference
implementation of OAuth 2.0 of panva, and the SD-JWT is checked with the
`SdJwtParser` of the `@openeudi/openid4vp` package (Apache-2.0), so an
independent implementation confirms the digests of the disclosures, the hash of
the presentation, and the binding of the key.

| File | Meaning |
| --- | --- |
| `fixtures.json` | The DPoP proof, the SD-JWT, the presentation, and the keys. |
| `gen_vc.mjs` | The generator of the file. |

The fixture holds these values:

| Value | Content |
| --- | --- |
| `dpop` | A DPoP proof of a token request, with the thumbprint of the key of the wallet and the moment of its creation. |
| `sdJwt` | An SD-JWT VC of the issuer with a holder binding, three selectively disclosable claims, and one claim that every presentation holds. |
| `presentation` | The presentation of the wallet with the key binding token that binds it to the nonce and the audience of the verifier. |

## Regenerating the fixtures

```sh
npx vite-node protocols/toolbox/test/fixtures/vc/gen_vc.mjs
```

The script reports whether the reference parser accepts the presentation.

## Expected results

| Check | Expected result |
| --- | --- |
| The DPoP proof | The signature, the method, the URI, the freshness, and the identifier of the proof match. The simulation uses the moment of the creation of the proof, so the check of the freshness stays stable. |
| The SD-JWT | The digests of the disclosures belong to the payload of the issuer, and the hash of the presentation covers the presented disclosures. |
| The presentation | The nonce and the audience of the key binding token match the request of the verifier. |
| A fresh SD-JWT | The parser of the reference implementation accepts the presentation. |
