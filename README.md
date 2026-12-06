<h1 align="center">
  <a href="https://protocoldev.org/"><img src="docs/assets/protocoldev-hero.png" width="100%" alt="ProtocolDev. Protocols are built to be implemented."></a>
</h1>

<p align="center">
  <strong><a href="https://protocoldev.org/#protocols">Open a workbench</a></strong>
  &nbsp;·&nbsp;
  <a href="https://github.com/protocoldevorg/protocoldev/discussions">Discussions</a>
  &nbsp;·&nbsp;
  <a href="#local-development">Local development</a>
</p>

<p align="center">
  <a href="https://github.com/protocoldevorg/protocoldev/actions/workflows/ci.yml"><img src="https://github.com/protocoldevorg/protocoldev/actions/workflows/ci.yml/badge.svg?branch=main" alt="ProtocolDev build and browser checks"></a>
</p>

ProtocolDev helps developers run real protocol flows and inspect the results. Discover a service, build and edit requests, or examine browser ceremonies and signed artifacts with the tools below.

## Workbenches

| Open a live workbench | Use it to | Source guide |
| --- | --- | --- |
| [WebAuthn / Passkeys](https://webauthn.protocoldev.org/) | Register and use a passkey, then inspect the challenge, origin, authenticator data, and verification result. | [WebAuthn](protocols/webauthn/README.md) |
| [OAuth / OpenID Connect](https://oauth.protocoldev.org/) | Discover issuer metadata and signing keys, verify ID tokens, and test authorization code with PKCE. | [OAuth / OIDC](protocols/oauth-oidc/README.md) |
| [Poppy Lab](https://poppy.protocoldev.org/) | Discover Personal Agent Protocol services, validate manifests, and inspect published OpenAPI operations and MCP tools. | [Poppy](protocols/poppy/README.md) |
| [A2A](https://a2a.protocoldev.org/) | Discover Agent Cards, send editable JSON-RPC or HTTP+JSON requests, and inspect responses, SSE events, and task state. | [A2A](protocols/a2a/README.md) |
| [Universal Commerce Protocol](https://ucp.protocoldev.org/) | Inspect merchant profiles, compare declared capabilities, and validate commerce JSON. | [UCP](protocols/ucp/README.md) |
| [AP2](https://ap2.protocoldev.org/) | Inspect payment mandate artifacts and check supported signatures and transaction bindings. | [AP2](protocols/ap2/README.md) |
| [OpenID4VCI](https://openid4vci.protocoldev.org/) | Inspect issuer metadata and credential offers, and build editable wallet requests. | [OpenID4VCI](protocols/openid4vci/README.md) |

[OpenID4VP](protocols/openid4vp/README.md) is in development. Its workbench builds editable credential requests and verifies supported wallet presentations. See the [roadmap](ROADMAP.md) for release scope and remaining work.

## Local development

Use **Node.js 22** and npm. The landing-page preview also requires **Python 3**.

```bash
git clone https://github.com/protocoldevorg/protocoldev.git
cd protocoldev
npm ci
npm run dev:site
```

Open [localhost:8000](http://localhost:8000/) to preview the catalog. If port 8000 is busy, run `npm run site:catalog` and then `python3 -m http.server 8001 --bind 127.0.0.1 --directory site`.

For local instructions specific to a workbench, use its source guide above. For example, `npm run dev --workspace=@protocoldev/ucp` serves UCP at [127.0.0.1:4173](http://127.0.0.1:4173/).

| Command | What it checks |
| --- | --- |
| `npm test` | Runs tests across the protocol workspaces. |
| `npm run build` | Generates the catalog and builds the site and workbenches. |
| `npm run test:browser --workspace=@protocoldev/webauthn` | Runs WebAuthn browser checks with Google Chrome and a virtual authenticator. |

## Repository structure

| Path | Contents |
| --- | --- |
| [`protocols/`](protocols/) | Workbench source, tests, manifests, and protocol documentation. |
| [`packages/brand/`](packages/brand/) | Shared typography, color tokens, platform header, and Silk motion. |
| [`site/`](site/) | Landing page and catalog generated from the workspace manifests. |
| [`RELEASES.md`](RELEASES.md) | CI, production verification, and deployment. |

## Discussions

Bring protocol questions, interoperability findings, and workbench ideas to [GitHub Discussions](https://github.com/protocoldevorg/protocoldev/discussions). Include the protocol version, what you tried, and a redacted request or response when useful. Use public test endpoints and remove credentials, tokens, and personal data.

## License

ProtocolDev’s original code is licensed under the [MIT License](LICENSE). Third-party files retain their existing licenses, including [IBM Plex Sans](packages/brand/fonts/OFL.txt) and the [vendored UCP schemas](protocols/ucp/vendor/2026-08-25/LICENSE).
