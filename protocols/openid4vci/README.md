# OpenID4VCI Workbench

A browser-side workbench for developers integrating OpenID for Verifiable Credential Issuance. It fetches Credential Issuer Metadata, optionally fetches OAuth Authorization Server Metadata, inspects credential offers, builds Authorization Code + PKCE and Credential Request artifacts, validates callback `state`, and inspects complete credential, deferred, and error responses.

## Use it

Run the workspace with `npm run dev --workspace=@protocoldev/openid4vci`. Use **Try EUDI test issuer** to load the European Digital Identity reference issuer, which publishes live OpenID4VCI 1.0 metadata and credential configurations.

1. Enter a Credential Issuer Identifier and choose the metadata profile used by the issuer. Fetch metadata, or paste it if browser CORS prevents the fetch. Fetch is initiated only after clicking the button.
2. Review the exact `credential_issuer`, derived well-known URL, authorization server, endpoint values, and credential configurations. Metadata JSON remains editable for offline inspection.
3. Paste an offer JSON object or fetch a `credential_offer_uri`. Review findings before choosing a grant or offered credential. Grants are optional; when multiple grants are present, a wallet chooses one based on support and issuer metadata. `tx_code` is sent only when the offer requires it.
4. Generate an authorization URL. Each build creates a fresh S256 PKCE verifier/challenge and random `state`. Paste callback values and validate `state` before putting a code into the token request template.
5. Build/edit a Credential Request using the selected profile, add the proof and other required fields, then use it with your own issuer integration. The workbench does not submit it.
6. Paste the Token Response to inspect fields with token values hidden by default. Paste the complete Credential/Deferred Credential/Error response and status to preserve unknown fields, enumerate every credential, highlight deferred issuance and notifications, display OAuth errors, and decode compact JWT header/payload.

## Profile coverage

- **OpenID4VCI 1.0 Final**: issuer metadata `credential_configurations_supported`, offer `credential_configuration_ids`, authorization details with `credential_configuration_id`, and proof array request templates.
- **OpenID4VCI draft 11**: legacy issuer metadata `credentials_supported`, offer `credentials`, and format-specific authorization/request fields.
- Both profiles preserve unknown JSON members for manual review. The selector is a profile aid, not a full schema validator. The user must choose the profile/version matching the issuer implementation.
- Multiple authorization servers can be advertised. This release slice selects the first from metadata; compare all advertised entries and their issuer metadata before use.

## Network and security behavior

- Metadata GETs and optional offer-URI GETs are initiated only by an explicit button action. They run from the user's browser with HTTPS-only URL validation, no cookies/credentials, redirects rejected, and a no-referrer policy. Cross-origin resource sharing (CORS) may block them; paste JSON is the fallback.
- The live EUDI test issuer allows browser access to Credential Issuer Metadata. Its Authorization Server Metadata endpoint is not browser-readable due to CORS. The workbench displays the exact URL as a link so developers can open it separately and paste its response.
- Authorization, token, Credential, deferred Credential, and Notification requests are **not sent**. The page does not collect a client secret or access token and does not mint, simulate, or supply credentials.
- Authorization response `state` is compared before the code is placed in the token request. PKCE material is newly generated per authorization URL build. Keep the verifier secret and use one-time, short-lived authorization/pre-authorized codes according to issuer and OAuth requirements; the workbench does not cache or replay codes.
- Offer and response fields may contain personal data, codes, or credentials. The workbench keeps data in page memory only; avoid using sensitive production values on a shared device. Do not share screenshots/logs containing credentials.
- JWT decoding is structural only. It does not verify signatures, issuer trust, key binding, expiration, status/revocation, credential schema, or claim semantics. A successful parse is not a valid credential.
- `credential_offer_uri` fetching is a developer convenience, not a safe substitute for wallet threat mitigations. Check the issuer, URI origin, unique/short-lived offer semantics, and required PIN independently.

## Scope and limits

This is an inspector and request builder, not an issuance client. It is useful where a developer needs to see real issuer metadata and offers, understand request shapes, correlate an OAuth callback, or inspect an issuer response. It does not call OAuth/token/credential endpoints, handle user login or consent, create cryptographic proofs, exchange grants, submit notifications, or certify conformance. Remote issuer coverage depends on CORS or a manually pasted response.

The profile structures are based on the [OpenID4VCI 1.0 Final specification](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html) and [draft 11](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-11.html). This workbench is not an OpenID Foundation conformance suite.

The Chrome smoke check fetches the live [EUDI test issuer](https://issuer.eudiw.dev/) metadata and verifies that its advertised credential configurations can be selected. The EUDI documentation describes support for Authorization Code and Pre-Authorized Code, mDoc and SD-JWT formats, deferred issuance, and other issuer features in its [issuer test guide](https://docs.eudi.dev/latest/test/issuer/). The workbench itself only inspects issuer data and builds request artifacts; it does not execute issuance.
