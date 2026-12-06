# WebAuthn and Passkeys Workbench

ProtocolDev’s passkey workbench runs real browser WebAuthn registration and authentication ceremonies. The browser calls `navigator.credentials.create()` and `navigator.credentials.get()`; the same-origin Cloudflare Worker checks the one-time challenge, exact origin, RP ID hash, authenticator flags, credential public key, and ES256 assertion signature.

## Run locally

```sh
npm run dev --workspace=@protocoldev/webauthn
```

Open `http://localhost:8788`. The dev command preserves the local request URL and sets `PUBLIC_ORIGIN` to match it. Use HTTPS for browser ceremonies outside `localhost`.

## Browser verification

With Google Chrome installed, run `npm run test:browser --workspace=@protocoldev/webauthn`. The test starts an isolated Wrangler Worker and uses Chrome's virtual CTAP2 authenticator to register and use a passkey through the page. It checks that the first browser session survives reload and that a second session can neither see its records nor clear them. For an authorized production check, append `-- --production` to run the same steps on `https://webauthn.protocoldev.org`, including verification of the Secure cookie flag.

## Production origin

The Worker accepts API requests only when their URL origin matches the configured `PUBLIC_ORIGIN`. The checked-in production configuration sets this to `https://webauthn.protocoldev.org` and declares that hostname as the Worker’s Cloudflare Custom Domain. The browser RP ID must exactly match the current page hostname in this workbench. The stricter exact-host policy avoids sharing credentials across subdomains.

## Ceremony options

Use **Create passkey** or **Sign in with passkey** to run the browser prompt in one action. The RP name defaults to ProtocolDev. The RP ID is this page's hostname. Leave the sign-in username blank to try a discoverable passkey.

Open **Registration options** to pick authenticator preferences, algorithms, attestation, and request details with controls grounded in WebAuthn Level 3. **View or edit options JSON** stays in sync with the picker. **Sign-in options** includes the request JSON. The editor accepts `publicKey` options and outer `mediation`, with base64url for binary fields. It passes the options to the browser's WebAuthn JSON parser where available. Use **Inspect browser response** to set custom challenges, user IDs, algorithms, attestation, hints, extensions, and other browser options. Results depend on the browser and authenticator. The inspected response stays in the tab.

In verified mode the Worker issues the challenge and user ID, uses this origin's RP ID, and verifies ES256 with no attestation. You can set the RP label, user name and display name, authenticator preferences, credential lists, timeout, mediation, hints, and extensions within that scope. A configured user verification policy is bound to the issued challenge. The Worker verifies the core WebAuthn response. Open **Extensions** in either ceremony to add an extension or edit its JSON inputs. Check **Extension results** after the ceremony to see what your browser returned. Extension inputs go to the browser. The app displays decoded client extension results in the tab. Results may be empty when the browser or authenticator lacks support.

## Verification scope

- Registration requests `attestation: "none"`; it checks the `fmt: none` response and supports ES256 P-256 COSE credential keys. It does not establish authenticator provenance or validate an attestation trust chain.
- Authentication verifies the DER-encoded ES256/P-256 assertion signature over authenticator data and hashed client data.
- Both ceremonies require a fresh, one-time challenge, exact origin, matching RP ID hash, and user presence. User verification is required by default. The verifier rejects reused challenges, changes to the signed backup eligibility flag, and non-advancing nonzero counters.

## Limits and privacy

Use a test label and an authenticator you control. Each browser session gets its own Cloudflare Durable Object, a fixed 30-minute expiry, and a host-only HTTP-only session cookie. The cookie is Secure on HTTPS and uses SameSite=Strict. Cloudflare deletes the active session records on reset or expiry. The browser or authenticator can retain the test passkey until you remove it there.

The session stores pending challenges and verified credential records, including test labels, public keys, identifiers, and signature counters. The browser keeps activity summaries in memory and the summaries omit credential IDs, signatures, and raw authenticator data. The Worker limits ceremony requests and session reads per Cloudflare location and applies separate challenge and credential caps to each session. Verified sign-in supports named and discoverable credentials in the browser session. Use a dedicated authentication system for production accounts and attestation trust.

## References

- [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
- [Cloudflare Workers Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)
