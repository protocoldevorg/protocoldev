# Poppy Lab

Poppy Lab is ProtocolDev's Personal Agent Protocol (PAP) workbench. It provides live tools for inspecting PAP services and a real PAP discovery endpoint at `https://poppy.protocoldev.org/.well-known/poppy.json`.

## Tools

- **Discover** reads and validates a service's PAP manifest, opens the first same-origin OpenAPI document in place, and shows the actual operations. Each operation expands to its published parameters, request body, and responses. The manifest and complete OpenAPI document are available as JSON.
- **Validate** checks a pasted manifest locally in the browser.
- **Test endpoints** reads a published OpenAPI JSON document or performs an MCP Streamable HTTP handshake and lists the server's advertised tools. Poppy shows server metadata, tool names and schemas, and the HTTP exchange. Reading MCP tools or a cross-origin OpenAPI declaration requires a click. The service must permit browser CORS for direct inspection. Paste its OpenAPI JSON to inspect a document when CORS blocks the browser request.
- **Manifest** validates and downloads a manifest for a service you operate.

Inspection requests use HTTPS, omit credentials, reject redirects, and cap JSON responses at 256 KiB. Poppy Lab does not proxy arbitrary URLs or store request bodies. The Poppy service publishes a read-only OpenAPI catalog API and read-only MCP tools backed by ProtocolDev's current live catalog. It contains no sample business accounts, fake orders, or write tools.

## Development and verification

```sh
npm run build --workspace=@protocoldev/poppy
npm run test --workspace=@protocoldev/poppy
npm run test:browser --workspace=@protocoldev/poppy
npm run package:release --workspace=@protocoldev/poppy
```

The browser check exercises the local Worker in Chrome and checks PAP discovery, manifest validation, OpenAPI, and MCP. The release workflow repeats the check against the public HTTPS deployment.

## Standard

- [Personal Agent Protocol 1.0 specification](https://personalagentprotocol.org/docs/1.0/spec)
- [Model Context Protocol Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
