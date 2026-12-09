# Releases

## Continuous integration

Every pull request and push to `main` installs from the lockfile, builds and tests the workspaces, and exercises WebAuthn, UCP, Poppy PAP, OAuth/OIDC, OpenID4VCI, AP2, A2A, OpenID4VP, and Protocol Toolbox in headless Chrome. Poppy's and OAuth/OIDC's browser checks use their packaged Worker assets. OpenID4VCI reads live metadata from the EUDI test issuer. Require the CI check in the `main` branch ruleset when the repository plan supports it.

## ProtocolDev landing site

With the site token and account variable configured, changes to the root site, brand package, or protocol package manifests automatically deploy the `protocoldev` Cloudflare Pages project from `main`. Run `npm run dev:site` to preview the catalog. `npm run site:build` assembles the public files in `site/dist`, and `npm run deploy:site` uploads that directory to Cloudflare Pages.

## Protocol releases

Protocol deployments use the **Release protocol** GitHub workflow when the protected production environment is configured. Its `hosted` promotion checks the approval rule, verifies the workspace, and deploys the declared target. The `operator` artifact promotion is currently available for WebAuthn only. When the GitHub environment is unavailable, use the local Wrangler release steps below. Finish and verify one protocol deployment before starting the next.

`protocoldev` is the canonical catalog and release metadata source because the landing page generator reads `protocoldev.*`. Keep release status and deployment fields there; do not maintain a second `brand.status` or `brand.deployment` source.

The release is blocked unless the workspace:

- is named `@protocoldev/<directory>`;
- sets `protocoldev.status` to `Ready for release` or `Live` in its `package.json`;
- declares `protocoldev.deployment.provider` as `cloudflare` and `.type` as `worker` or `pages`;
- defines `build` and `test` scripts.

For a Worker, `deployment.target` must match the top-level `name` in `wrangler.toml`, and `deployment.config` is relative to that workspace. For Pages, `deployment.target` is the Pages project name and `deployment.output` is a repository-relative directory inside that workspace; the workflow confirms the built directory exists. It uses those validated values directly in Wrangler's deploy command. A workspace `deploy` script can remain as a local convenience, but the release workflow does not execute it with production credentials.

Workflow promotions run the readiness check against `main`.

## GitHub and Cloudflare setup

Set the repository variable `CLOUDFLARE_ACCOUNT_ID` to the Cloudflare account ID. Create the `protocoldev-production` environment, restrict deployments to `main`, and add a required reviewer. The release workflow checks that the reviewer rule exists before entering the approval job. GitHub withholds the approval until a reviewer signs off, and the deploy job waits for that approval.

Worker releases reuse the Cloudflare credential that already signs in locally instead of minting a new token. Store the Wrangler OAuth session as the `CLOUDFLARE_OAUTH_CREDENTIALS` secret on the environment that runs the deploy job. The value is the contents of `~/.wrangler/config/default.toml` with `oauth_token`, `refresh_token`, `scopes`, and an `expiration_time` in the past. The workflow writes it to the runner, Wrangler refreshes the short-lived access token, and the deploy runs under the same account. When that secret is absent the workflow falls back to `CLOUDFLARE_API_TOKEN`.

The `site-production` workflow uses `CLOUDFLARE_API_TOKEN` with Cloudflare Pages permissions. It runs automatically after the account variable and site token are set. The protocol release workflow deploys Workers from the same environment, using the OAuth session for Workers and the API token for Pages. Grant each credential only the permissions it needs.

The site deploy uses Cloudflare Pages Direct Upload via Wrangler. Protocol workspaces declare their Cloudflare deployment in `protocoldev.deployment`, so each one can use a separate Worker name, route, or Pages project without coupling its release to another protocol.

The community page uses the ProtocolDev Discussions GitHub App installed on the public repository. Configure `DISCUSSIONS_CLIENT_ID`, `DISCUSSIONS_CLIENT_SECRET`, `DISCUSSIONS_APP_KEY` (base64 PKCS#8), and `DISCUSSIONS_SESSION_KEY` (32 random bytes encoded as hex) through the production Pages secret store. The app callback is `https://protocoldev.org/api/discussions/callback`. Verify the discussion index, an existing thread, and the GitHub sign-in redirect after a site deployment.

### Local Worker release

When GitHub's protected production environment is unavailable, use the same Wrangler Worker release path as Poppy for any ready Worker:

1. From `main`, run `npm ci`, then `npm run build --workspace=@protocoldev/<protocol>` and `npm run test --workspace=@protocoldev/<protocol>`.
2. Deploy the manifest's Worker target with `npx wrangler deploy --config protocols/<protocol>/wrangler.toml --strict`. A workspace may expose this exact command as `npm run deploy --workspace=@protocoldev/<protocol>`.
3. Run that protocol's production browser verifier when available, then check its public HTTPS URL and protocol endpoints. Change the catalog status to `Live` only after these checks pass.

Worker custom domains create their DNS records during deployment. This avoids a separate DNS change for each protocol. OAuth/OIDC, OpenID4VCI, and Poppy use this path at `oauth.protocoldev.org`, `openid4vci.protocoldev.org`, and `poppy.protocoldev.org`, respectively.

## Release review

Before marking a workspace `Ready for release`, review its build and tests, exercise its key inputs and outputs, check empty and error states, verify the desktop and mobile layouts, and review security boundaries such as external requests, credentials, and trace redaction. After deployment, verify its public HTTPS URL and protocol discovery or health endpoints before changing the catalog status to `Live` and adding `protocoldev.url`. The WebAuthn release workflow also runs registration, authentication, and session checks against the public HTTPS origin in a separate job after deploy.

## Current readiness

See the [live protocol catalog](https://protocoldev.org/#protocols) and [workbench roadmap](ROADMAP.md) for the current public URLs, verification scope, and remaining work.

## Adding a protocol release

Keep protocol-specific source, tests, tooling, and deployment configuration under `protocols/<name>/`. Give the workspace `build` and `test` scripts and add a `protocoldev` object to its manifest. The catalog uses its title, protocol, standard, area, summary, status, and display order. The public catalog includes workbenches marked `Live` with an HTTPS URL. Run `npm run site:catalog` to regenerate the catalog.

A Worker example follows.

```json
{
  "protocoldev": {
    "status": "In development",
    "deployment": {
      "provider": "cloudflare",
      "type": "worker",
      "target": "protocoldev-example",
      "config": "wrangler.toml"
    }
  }
}
```

A Pages workspace instead declares its Pages project and build output:

```json
{
  "protocoldev": {
    "status": "In development",
    "deployment": {
      "provider": "cloudflare",
      "type": "pages",
      "target": "protocoldev-example",
      "output": "protocols/example/dist"
    }
  }
}
```

Keep the status at `In development` until its pre-release checks are complete. After review and successful CI, change the status to `Ready for release`, merge to `main`, and dispatch **Release protocol** for that directory. Once deployed and verified, update the public status and URL in the same `protocoldev` metadata. Use the same release checks for later updates to a `Live` workbench.
