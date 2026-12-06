# ProtocolDev landing page

Static homepage source for the protocoldev.org root domain. It is separate from protocol workbenches and reads its workspace index from protocols.json.

Protocol workbenches are discovered from protocols/*/package.json. Add a protocoldev object to a package.json to set its visitor-facing title, full protocol name, short standard label, area, summary, status, display order, and optional HTTPS URL. The public directory includes only workbenches marked `Live` with an HTTPS URL. When there are multiple workbenches, visitors can filter by standard and search names, areas, and summaries. Root builds regenerate the catalog automatically.

Run `npm run dev:site` for a local preview. `npm run site:build` generates the catalog and assembles public files in `site/dist`. `npm run deploy:site` publishes that output to the Cloudflare Pages project named `protocoldev`. Cloudflare Pages serves the preview at its `pages.dev` hostname. Attach `protocoldev.org` and `www.protocoldev.org` as Pages custom domains and point each hostname to `protocoldev-bvg.pages.dev` with Cloudflare CNAME records (Cloudflare normally provisions these through the custom-domain flow).

The page uses the shared brand fonts. Their license is in `packages/brand/fonts/OFL.txt`. The `_headers` file applies a restrictive Content Security Policy and baseline browser security headers.
