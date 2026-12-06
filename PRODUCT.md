# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Developers implementing web protocols and the site owners who publish them. They need to inspect a live domain, understand its advertised capabilities, validate protocol documents and tokens, and build a correct manifest.

## Product Purpose

`protocoldev` is a monorepo for protocol tooling and reference implementations. Poppy Lab is its first interactive workbench, focused on the Personal Agent Protocol (PAP). Success means a developer can move from a website URL to a clear view of its discovery metadata and supported sign-in, API, and agent-tool surfaces, then verify or build the documents needed for an implementation.

## Positioning

Poppy Lab makes protocol behavior observable in a browser: it combines live site inspection, validation, a manifest builder, and request/response traces. It complements the protocol documentation and reference implementation; it does not claim that an arbitrary site supports Poppy.

## Operating Context

The primary entry point is a website URL. The workbench inspects standard discovery documents and, when the site advertises them, related OAuth metadata, APIs, MCP tools, and agent endpoints. Developers may also validate JSON/JWTs or create `poppy.json` and agent client metadata. Public active tests require an HTTPS target. The configured Cloudflare domain is `poppy.protocoldev.org`; it is not yet deployed.

## Capabilities and Constraints

- Poppy Lab currently supports PAP 1.0 and 1.1.
- Poppy Lab has Playground, Validator, MCP Inspector, and Manifest Builder workspaces; the monorepo adds focused UCP, A2A, WebAuthn, AP2, OpenID4VCI, and OpenID4VP workbenches.
- The repository is intended to host additional protocol workspaces; Poppy is one directory under `protocols/`.
- ProtocolDev should present one catalog grouped by developer task, with focused workbench pages for each protocol. OAuth and OpenID Connect share an identity/sign-in workbench; OpenID4VCI and OpenID4VP have separate issuance and presentation workbenches under a shared verifiable-credentials area; WebAuthn/passkeys, MCP, A2A, AP2, and UCP each keep their distinct protocol flow.
- Poppy Lab remains the PAP-focused workspace. Its existing OAuth/OIDC flows and inspectors may grow, while unrelated protocol behavior stays in an independent workspace or focused workbench.
- Shared JSON, JWT/JWKS, validation, and trace components may be reused when they remain protocol-neutral; protocol state and requirements stay within their workbench.
- A local UI preview is not a deployed public service. Do not present the Cloudflare target as live until it is deployed and verified.
- Testing a real site can expose third-party behavior and credentials. Keep production credentials out of test flows and traces.

## Brand Commitments

- The parent project is `protocoldev`; the current tool is named `Poppy Lab`.
- The user chose a text wordmark and asked to remove the separate decorative logo from the page header.
- `personalagentprotocol.org` is a reference for clarity and simplicity, not a visual identity to copy.

## Evidence on Hand

- The Poppy implementation, schemas, UI, and tests live in `protocols/poppy/`.
- The built-in reference server and example data are demonstrations. No customer logos, testimonials, adoption figures, or production deployment are confirmed.

## Product Principles

- Start with the developer's target URL.
- Show what a site actually publishes and what the tool requests.
- Keep raw protocol inputs and outputs inspectable, with details disclosed when useful.
- Make validation outcomes and next steps clear without claiming capabilities a target site does not advertise.
- Keep the sandbox distinct from production credentials and unverified public deployment.
