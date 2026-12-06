# UCP Workbench

Inspect the Universal Commerce Protocol profile that a merchant publishes at `/.well-known/ucp`. The workbench reads the real public profile, validates its structure, and shows the services, transports, capabilities, and payment handlers it declares.

## Developer workflows

- Enter a merchant origin or its exact profile URL. The **Try Blueprint’s live profile** shortcut loads [Blueprint's live merchant profile](https://blueprint.bryanjohnson.com/.well-known/ucp).
- Paste a platform profile to compare exact declared capability versions. A capability with declared parents appears in the overlap only when all those parents also match. This is a comparison of declared versions and parents. Use the UCP negotiation rules for a runtime decision.
- Validate pasted business and platform profiles against the pinned UCP release schemas. Checkout requests, checkout responses, and orders have local checks for their core structure. These checks cover the base fields and leave extension contracts, signatures, and payment data to the applicable implementations.

The browser makes a single cross-origin HTTPS GET for discovery. The merchant must allow browser reads through CORS. If discovery is blocked, paste a copy of the profile into **Validate JSON**. Discovery requests end at the public profile. Pasted data is processed in the tab. The HTML uses `Cache-Control: public, no-transform` to prevent automatic analytics script injection by the edge. Discovery and the JSON editor limit documents to 256 KiB.

## Development and verification

Run these commands from the repository root after installing the workspace dependencies.

```sh
npm run dev --workspace=@protocoldev/ucp
npm run test --workspace=@protocoldev/ucp
npm run package:release --workspace=@protocoldev/ucp
npm run test:browser --workspace=@protocoldev/ucp -- --packaged --with-live-profiles
```

Vite serves the dev workbench at `http://127.0.0.1:4173`. The packaged Chrome check runs the production assets locally in Wrangler and exercises discovery, profile comparison, the local validator, and the mobile layout. With `--with-live-profiles`, it reads the published profiles from Blueprint, Allbirds, and Kith. The default browser check uses a fixture for repeatable CI.

## Schema sources

The profile validators use the official UCP [`v2026-08-25` release](https://github.com/Universal-Commerce-Protocol/ucp/releases/tag/v2026-08-25). The vendored files in `vendor/2026-08-25` are the two discovery schemas and their referenced schema dependencies from [upstream commit `87dd4b1`](https://github.com/Universal-Commerce-Protocol/ucp/tree/87dd4b1fcff9105d68173120897237fa784c74ef/source/schemas), under Apache 2.0. The build compiles the schemas into standalone browser validators and includes the license in the deployed assets.

When updating the release, review the versioned profile schemas and their reference dependencies, update the pinned files and compiler paths together, and recheck the live merchant samples. See the [versioned UCP overview](https://ucp.dev/2026-08-25/specification/overview/) for supported roles and transport semantics.
