# ProtocolDev

[ProtocolDev](https://protocoldev.org/) is a collection of workbenches for developers implementing and debugging protocols against real services, browsers, and credentials.

## Workbenches

| Workbench | What you can do |
| --- | --- |
| [Poppy Lab](protocols/poppy/README.md) | Discover Personal Agent Protocol manifests, inspect OpenAPI operations and MCP tools, and validate published manifests. |
| [OAuth / OpenID Connect](protocols/oauth-oidc/README.md) | Inspect issuer metadata and signing keys, verify ID tokens, and test authorization code with PKCE. |
| [UCP](protocols/ucp/README.md) | Discover merchant profiles and validate commerce JSON. |
| [A2A](protocols/a2a/README.md) | Discover agents and inspect JSON-RPC, HTTP+JSON, SSE, and task behavior. |
| [WebAuthn / Passkeys](protocols/webauthn/README.md) | Run browser registration and authentication ceremonies and inspect their verification results. |
| [AP2](protocols/ap2/README.md) | Inspect mandate artifacts, signatures, and transaction bindings. |
| [OpenID4VCI](protocols/openid4vci/README.md) | Inspect credential issuers and offers and build wallet requests. |
| [OpenID4VP](protocols/openid4vp/README.md) | Build DCQL requests and verify supported wallet presentations. In development. |

The [live catalog](https://protocoldev.org/#protocols) lists deployed workbenches. The [roadmap](ROADMAP.md) describes their scope and release status.

## Discussion

Use [GitHub Discussions](https://github.com/protocoldevorg/protocoldev/discussions) for protocol questions, interoperability reports, and workbench ideas. Share public test endpoints and redact tokens, credentials, and personal data from request and response examples.

## Local development

```bash
npm ci
npm run dev:site
npm test
npm run build
```

The npm workspaces live under `protocols/`. The root build generates the landing page catalog from the workspace manifests and builds the workbenches. See [Releases](RELEASES.md) for verification and deployment.
