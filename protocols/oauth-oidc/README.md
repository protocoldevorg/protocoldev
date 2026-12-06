# OAuth and OpenID Connect

A separate ProtocolDev workbench for OAuth 2.0 and OpenID Connect, deployed independently from Poppy at `https://oauth.protocoldev.org/`.

## Tools

- Read real OAuth authorization server or OpenID Provider discovery metadata, check issuer equality and schema requirements, and inspect public JWKS.
- Verify ID token signatures and claims in the browser.
- Exercise authorization code with PKCE against a provider configured for a public client and the workbench callback URI.

The app reads issuer metadata and keys directly from the browser with credentials omitted, redirects rejected, and bounded response sizes. It exchanges authorization codes directly with the issuer. It does not proxy provider requests or store tokens on the server.

## Development and verification

```sh
npm run build --workspace=@protocoldev/oauth-oidc
npm run test --workspace=@protocoldev/oauth-oidc
npm run test:browser --workspace=@protocoldev/oauth-oidc
npm run package:release --workspace=@protocoldev/oauth-oidc
```

## Standards

- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OAuth 2.0 Authorization Server Metadata, RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)
- [OAuth 2.0 Security Best Current Practice, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)
