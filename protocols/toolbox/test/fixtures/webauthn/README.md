# WebAuthn fixtures

`ceremonies.json` holds a real passkey ceremony that a Chromium instance with
the virtual authenticator of the DevTools protocol performed. The values are
the output of a real browser and a real authenticator, not a hand written
blob.

| File | Meaning |
| --- | --- |
| `ceremonies.json` | The registration and the authentication of one passkey. |
| `gen_webauthn.mjs` | The generator of the file. |

The fixture holds two ceremonies:

| Ceremony | Content |
| --- | --- |
| `registration` | The client data, the attestation object, the credential identifier, and the transports of a registration with the attestation format `none`. |
| `authentication` | The client data, the authenticator data, the signature, and the user handle of an assertion for that credential. |

The public key of the credential is inside the attested credential data of the
attestation object, so the test suite verifies the signature of the assertion
with the key of the registration. The signature is a DER encoded ECDSA
signature over the authenticator data and the SHA-256 hash of the client data,
as the specification of WebAuthn requires.

The virtual authenticator of Chrome produces an EC2 key with the algorithm
ES256, so the fixture exercises the conversion of a DER signature into the raw
form that WebCrypto expects.

## Regenerating the fixtures

```sh
npm run build --workspace=@protocoldev/toolbox
node protocols/toolbox/test/fixtures/webauthn/gen_webauthn.mjs
```

The script drives a Chromium instance with the virtual authenticator of the
DevTools protocol, so the ceremony is a genuine one. The relying party of the
fixture is `localhost`, because Chrome rejects an IP address as the relying
party identifier of a virtual authenticator.

## Expected results

| Check | Expected result |
| --- | --- |
| The attestation object of the registration | The format `none`, the public key with the algorithm ES256, and a matching hash of the relying party. |
| The signature of the assertion | Valid, with the key of the registration. |
| The hash of the relying party | The hash of `localhost` matches; the hash of another relying party is reported. |
| The claims of an ID token | The signature, the issuer, the audience, the nonce, the context class, and the confirmation claim match the expected values. |
