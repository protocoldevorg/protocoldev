# ProtocolDev roadmap

## Information architecture

The ProtocolDev landing page should be a catalog of focused protocol workbenches, grouped by the developer task. A shared catalog gives users one place to find tools; each protocol gets a focused workbench because its roles, messages, and validation steps differ.

| Area | Workbench pages | Page boundary |
| --- | --- | --- |
| Identity and sign-in | OAuth / OpenID Connect; WebAuthn / passkeys | Keep OAuth and OIDC together because OIDC adds an identity layer to OAuth. Keep browser passkey ceremonies separate because they use a different browser and authenticator flow. |
| Verifiable credentials | OpenID4VCI; OpenID4VP | Give issuance and presentation separate pages: VCI centers on issuer-to-wallet issuance, while VP centers on wallet-to-verifier presentation. Share credential-format inspection and cryptographic helpers where the formats overlap. |
| Agent connectivity | MCP inspection in Poppy Lab; A2A | Poppy inspects MCP services as part of a PAP integration. A2A has its own endpoint and task inspector. |
| Agent commerce | AP2 | Keep mandate creation and verification focused on the parties and artifacts in the payment authorization flow. |
| Commerce | UCP | Inspect published merchant profiles and validate existing checkout and order JSON. |
| Personal agent reference | Poppy Lab | Poppy is the Personal Agent Protocol workbench for website discovery, manifest validation, and OpenAPI and MCP inspection. OAuth and OIDC have a separate workbench. |

Each workbench should use a consistent shell with a short protocol overview and task-oriented views such as **Inspect**, **Validate**, or **Build** where that protocol needs them. OAuth and OIDC share one workbench; OpenID4VCI and OpenID4VP stay separate because issuance and presentation have different actors and flows. Reuse neutral components such as JSON viewers, key/JWT inspection, validation findings, and request traces; keep protocol-specific behavior and state inside its workspace.

## Implementation tracker

This table tracks the live workbenches and the scope still in development.

| Order | Protocol | Workbench | Status |
| ---: | --- | --- | --- |
| 1 | OAuth / OpenID Connect | `protocols/oauth-oidc/` | Live at [oauth.protocoldev.org](https://oauth.protocoldev.org/). Inspect issuer metadata and signing keys, verify ID tokens, and exercise authorization code with PKCE. |
| 2 | MCP | Poppy Lab | MCP inspection is available within Poppy. A standalone Streamable HTTP workbench still needs protocol coverage and a safe design for remote endpoint access. |
| 3 | UCP | `protocols/ucp/` | Live at [ucp.protocoldev.org](https://ucp.protocoldev.org/). Chrome verified Blueprint, Allbirds, and Kith on the production HTTPS origin. |
| 4 | A2A | `protocols/a2a/` | Live at [a2a.protocoldev.org](https://a2a.protocoldev.org/). Production Chrome called a real HTTP+JSON Agent Card validator; official sample verified JSON-RPC request, SSE, and task listing/retrieval. Limits documented |
| 5 | WebAuthn / passkeys | `protocols/webauthn/` | Live at [webauthn.protocoldev.org](https://webauthn.protocoldev.org/). Chrome verified registration, sign-in, reload, and isolated sessions over public HTTPS with a virtual authenticator. A physical authenticator remains unverified. |
| 6 | AP2 | `protocols/ap2/` | Live at [ap2.protocoldev.org](https://ap2.protocoldev.org/). Inspect AP2 artifacts, check signatures and mandate bindings, and prepare editable unsigned claims. |
| 7 | OpenID4VCI | `protocols/openid4vci/` | Live at [openid4vci.protocoldev.org](https://openid4vci.protocoldev.org/). Inspect issuer metadata and credential offers and build editable wallet requests. |
| 8 | OpenID4VP | `protocols/openid4vp/` | In development. Independent wallet checks passed for compact and multisigned encrypted mdoc flows. Chrome verified encrypted mdoc via the Digital Credentials API and an independent wallet's HTTPS direct post. An independent issuer and wallet also completed certificate-backed SD-JWT VC verification. Native phone-wallet presentation and signed cross-device requests remain open. |

The catalog lists workbenches after public verification. Poppy, OAuth/OIDC, UCP, WebAuthn, AP2, OpenID4VCI, and A2A are live. OpenID4VP remains in development.

## Reusing existing tools

Reuse upstream implementation code when it makes a workbench test a real endpoint, server, or browser ceremony. Integrate the protocol behavior into the shared ProtocolDev shell so each tool still feels like one part of the platform. Prefer maintained libraries, protocol clients, conformance cases, and schemas over importing an entire hosted product UI.

The audit found several plausible commercial-reuse candidates, subject to a file-by-file and dependency review:

| Candidate | License signal | Useful reuse |
| --- | --- | --- |
| [MCP Inspector](https://github.com/modelcontextprotocol/inspector/blob/main/LICENSE) | Apache-2.0 for new/relicensed code, with older MIT contributions | Real-target MCP client and protocol exchange inspection |
| [A2A Inspector](https://github.com/a2aproject/a2a-inspector/blob/main/LICENSE) | Apache-2.0 | Agent Card discovery, task requests, and JSON-RPC traces |
| [WebAuthn.io](https://github.com/duo-labs/webauthn.io/blob/main/LICENSE) | BSD-3-Clause reported for the source repository | Compare or adapt real browser registration and authentication ceremony handling |
| [AP2](https://github.com/google-agentic-commerce/AP2/blob/main/LICENSE) | Apache-2.0 | Mandate examples and protocol artifacts, with simulated payment boundaries labeled |
| [UCP specification repository](https://github.com/Universal-Commerce-Protocol/ucp/blob/main/LICENSE) | Apache-2.0 | Official schemas, examples, and conformance material |
| [JWT.io debugger](https://github.com/jsonwebtoken/jsonwebtoken.github.io/blob/master/LICENSE) | Apache-2.0 | Token inspection patterns, extended with clear parse/signature/trust distinctions |

Treat these as candidates, not a blanket approval to copy every repository file. Preserve required copyright and license notices, mark modifications where required, include applicable NOTICE material, review transitive dependencies and assets, and do not imply endorsement or use upstream trademarks. A repository license does not grant permission to copy its hosted website, use its service/API, or redistribute its branding.

Prefer published packages for maintained upstream code. Dependabot can propose package updates for review and CI. For source we adapt directly, record the upstream repository, release or commit, applicable notices, and local changes. Bring upstream fixes into a pull request and run the workbench checks against the revised code before merging.

Keep tools link-only when their application license is absent or unclear, including the OpenID Foundation Conformance Suite and several OAuth/credential hosted playgrounds. Do not integrate Qualys SSL Labs API without explicit commercial permission; its service terms restrict commercial use. Internet.nl's Apache-licensed code is a possible later self-hosting candidate, but its operational footprint and separate API terms need review. The full ranked list and source links are in the Codex thread titled “Audit real protocol developer tools.”
