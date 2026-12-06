# OpenID4VP Workbench

Build editable DCQL requests, inspect verifier authorization URIs and Request Objects, and invoke an installed wallet through the browser's Digital Credentials API. Send a cross-device wallet link, then decrypt and verify supported presentations in the browser.

- [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- [DCQL](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-6)
- [OpenID4VP over the Digital Credentials API](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A)
- [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials/)
- [OpenID4VC High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html)

## Use the workbench

1. Open **Build a credential query** and select a credential format. Add a query with your wallet's document type or credential type and the claim paths you need. The age check shortcut adds an ISO mdoc mobile driver's license query for `age_over_18`.
2. Review or edit the authorization JSON. The builder adds `client_metadata.vp_formats_supported` for guided credential queries. Enter format-specific algorithms, claim and credential sets, trust authorities, and extension values directly in the JSON. Use **New nonce** before sending a request again.
3. Select **Request from wallet** on a compatible browser with a test wallet. The browser handles consent. You can use unsigned `dc_api` or `dc_api.jwt`. For an encrypted request, generate an ephemeral ECDH-ES key for A128GCM or A256GCM. The request contains only the public key. Generate a new key for another request.
4. For an existing verifier, paste its authorization URI, request JSON, compact signed Request Object, or multisigned JWS JSON. For a request with `request_uri`, obtain the Request Object from your verifier or wallet and paste it. For browser invocation, the original signed object must list this workbench origin in `expected_origins`. The wallet checks the verifier identity and signature.
5. Open **Request from another device** to turn an editable DCQL draft into an unsigned `openid4vp://` or HTTPS wallet link. Choose A128GCM or A256GCM, copy the URI or scan the QR code with a compatible test wallet, and leave the tab open. The receiver obtains the encrypted `direct_post.jwt` and the tab checks the response state.
6. Inspect captured response JSON or form-encoded `direct_post` bodies. The inspector compares query IDs, presentation counts, required credential sets, and supplied response state. To open an encrypted capture, use **Decrypt response** with its matching test key. The verifier must advertise that key in the original request.
7. Open **Verify presentation proofs** for ISO mdoc and SD-JWT VC. Supply independently obtained issuer certificates or public JWKs keyed by credential query ID. Use the exact original verifier origin for a DC API capture. The workbench checks issuer trust and signatures, the required holder binding, nonce and audience or session transcript, and the presented claims against DCQL. It reports proof and DCQL findings separately in the result. Credential status and revocation checks are outside the local verification. Requests with transaction data can be inspected, but their transaction bindings cannot be verified here.

The request inspector reports structural findings for Request Objects. It delegates verifier identity and signature validation on invocation to the wallet. The proof checker uses [OpenEUDI's Apache-2.0 verifier](https://github.com/openeudi/openid4vp) with explicit issuer trust and the presentation's request context. Covered response modes include `dc_api`, `dc_api.jwt`, `direct_post`, and `direct_post.jwt` for local verification. The cross-device receiver accepts encrypted `direct_post.jwt` responses for the generated unsigned `redirect_uri:` client ID. Wallets that require a signed request need their own verifier for this flow. Request URI retrieval, receiving plaintext presentations, signed cross-device requests, and additional proof formats remain release work.

### Cross-device response handling

The browser sends only an ephemeral key ID, negotiated encryption algorithm, and random state to open a receiver. The QR code contains the editable request and public key. A separate random bearer token grants read and delete access and stays in memory in the originating tab. The callback accepts one encrypted response or a recognized wallet error with matching state. Error descriptions and links are discarded. A successful identical retry receives the same acknowledgment. The browser checks the decrypted state before accepting the response, and proof verification checks the request nonce and credential binding. Ciphertext becomes unavailable on receipt, cancellation, or expiry. An alarm removes an expired session after five minutes. Neither credential decryption keys nor plaintext presentations are sent to the Worker.

Use test credentials you control. This workbench checks the protocol exchange and does not establish a production login, authorize an action, or identify who scanned a shared authorization link. See [OpenID4VP session fixation considerations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-14.2).

The build includes `licenses/openid4vp-dependencies.txt` with the notices from its installed runtime dependencies.

## Local validation

```sh
npm run test --workspace=@protocoldev/openid4vp
npm run build --workspace=@protocoldev/openid4vp
npm run test:browser --workspace=@protocoldev/openid4vp
```

Set `OPENID4VP_REQUEST_OBJECT_FILE` to a locally saved response JSON containing `request` to exercise a fresh verifier Request Object in Chrome. Set `OPENID4VP_EXERCISE_NATIVE=1` to exercise the platform invocation and cancellation on a Chrome host with the request API and no paired test wallet. The [EUDI reference verifier](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint) returned an ES256 Request Object for a test mdoc PID query from its public development API. No credential data was submitted to EUDI.

### Independent wallet interoperability

eudi-dev v3.14.0 in strict mode returned one mdoc and one SD-JWT VC test presentation through its Digital Credentials browser extension. ProtocolDev sent guided-format JSON through the browser entry point and checked each returned envelope. The wallet used locally generated test credentials.

To repeat this check, download Chrome for Testing using Playwright and use the [eudi-dev extension instructions](https://github.com/eudi-dev/eudi-dev/blob/main/docs/wallet/browser-extension.md). Serve the test wallet on loopback with `--pid --auto-accept --mode strict --storage memory` and a temporary `--wallet-dir`. Generate its extension for that loopback URL and set `OPENID4VP_TEST_WALLET_EXTENSION` to the unpacked directory when running `test:browser`. The verifier uses a new browser profile and removes it when the run ends. Set `OPENID4VP_TEST_WALLET_TRUST_FILE` to a local `{ "pid": { "certificates": [...] } }` JSON file with the wallet's public issuance CA certificates to also check encrypted mdoc proof verification, changed nonce rejection, and the built-in SD-JWT VC's HAIP certificate-chain failure.

Run `npm run test:signed-wallet --workspace=@protocoldev/openid4vp` with that test wallet listening at `http://localhost:4198` to repeat the compact and multisigned mdoc exchanges. The harness sends each returned encrypted presentation only to its originating loopback verifier and checks the final transaction status. `OPENID4VP_TEST_WALLET_ORIGIN` overrides that loopback address.

Chromium verified an encrypted mdoc presentation and rejected it after the request nonce changed. The independent verifier accepted both signed exchange variants. A separate SD-JWT VC unit test passed with pinned issuer JWK, bound holder proof, and matching claims, and rejected a changed audience, nonce, or disclosure. The eudi-dev built-in SD-JWT VC passed envelope and wallet transport checks, but its certificate chain embeds the trust anchor and the HAIP proof check rejects it. A successful native phone-wallet presentation is still pending. The cross-device check below covers an independently issued certificate-backed SD-JWT VC.

### Independent cross-device validation

The branded Chromium workbench created an unsigned wallet link and QR code. The strict eudi-dev wallet accepted the authority, matched the DCQL PID query, posted an encrypted mdoc to the HTTPS Worker, and received HTTP 200. The originating tab checked state and verified the credential against issuance certificates obtained through the wallet's separate public trust list. The receiver rejected plaintext presentations and an error with an incorrect state. The response could not be read without the tab's access token, and the tab closed the receiver after fetching the response.

To reproduce, start local Wrangler on HTTPS port 4197 with `--local-protocol https --no-infer-origin-from-routes --var PUBLIC_ORIGIN:https://localhost:4197`. Extract its local HTTPS certificate and start the eudi-dev test server on port 4198 in strict, memory-only mode with `--pid --auto-accept` and `--tls-ca <local-https-certificate>`. Set `NODE_EXTRA_CA_CERTS` to the same local certificate and `OPENID4VP_TEST_WALLET_BINARY` to the eudi-dev executable, then run `npm run test:cross-device --workspace=@protocoldev/openid4vp`. The harness rejects non-loopback test hosts.

The same harness verified a certificate-backed, holder-bound SD-JWT VC from eudi-dev's issuer CLI. The issuer used an ECDSA-SHA256 leaf certificate signed by a separate local test CA. The credential's `x5c` contained the leaf and excluded the trust anchor. Chromium verified the issuer chain, holder proof, age disclosure, nonce, and audience. An earlier credential issued using a SHA-1 certificate was rejected.

For this variant, create a dedicated P-256 holder key and run the test wallet with that key using `--key`. Use `eudi issue sdjwt` with a separately generated issuer signing key and leaf-only chain through `--key` and `--cert`. Issue `age_over_18: true` and make `cnf` always disclosed with the holder's public JWK. Import the issued test credential into the wallet. Set `OPENID4VP_TEST_SD_JWT_ISSUER_CA` to the issuer root PEM file and `OPENID4VP_TEST_SD_JWT_VCT` to the credential's VCT before rerunning the harness.
