# Protocol workspaces

Each protocol lives in its own workspace directory under `protocols/`. Keep protocol-specific source, tests, tooling, and deployment configuration together so each project can evolve independently within the monorepo.

## Landing page catalog metadata

The ProtocolDev landing page discovers each workspace from protocols/*/package.json. Add this optional package field to control its catalog entry:

    {
      "protocoldev": {
        "title": "Human-readable workspace title",
        "protocol": "Protocol name and version",
        "summary": "One concise sentence for developers.",
        "status": "In development",
        "order": 10,
        "url": "https://example.org"
      }
    }

Only an HTTPS url is linked. If a field is omitted, the catalog generator falls back to the package name and README. npm run site:catalog regenerates the index, and the root build runs it automatically.
